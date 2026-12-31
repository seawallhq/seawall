//! Every case of the refused-input list of `common`, run on [`helper::parse_args`] on every host:
//! each refused case must be refused with its reason, and each accepted case,
//! read-only or write, must pass. The accepted cases show that the refusals come from the rules
//! and not from a check that refuses everything. `binary.rs` runs the same cases on the built
//! binary on Linux.

mod common;

use common::facts;
use helper::signature::REASONS;
use helper::{BatchEntry, Command, Refusal, check_step, parse_args, parse_batch, read_batch};
use protocol::facts::Fact;
use protocol::kind::Kind;
use protocol::steps::{IMPLEMENTED_STEPS, StepType};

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
    common::check_counts();
}

/// Each fact that the helper reads has a refused case with a wrong number of words, and one with a
/// word that does not have its form when it takes any.
#[test]
fn each_fact_has_a_count_case_and_a_form_case() {
    for cases in facts::all().iter().filter(|c| c.fact.is_implemented()) {
        let takes = cases.fact.arguments().len();
        let of_count = |right: bool| {
            let mut words = cases.refused.iter().map(|case| case.words.len() - 2);
            words.any(|n| (n == takes) == right)
        };
        assert!(of_count(false), "{:?}", cases.fact);
        assert_eq!(of_count(true), takes > 0, "{:?}", cases.fact);
    }
}

/// A fact that is only declared is an unknown one, alone and with a word, in a call and in a batch.
#[test]
fn a_declared_fact_is_unknown() {
    let os_release = || BatchEntry::Fact {
        fact: Fact::OsRelease,
        arguments: Vec::new(),
    };
    for fact in Fact::ALL.iter().filter(|f| !f.is_implemented()) {
        let all = facts::all();
        let cases = all.iter().find(|c| c.fact == *fact).unwrap();
        assert_eq!(cases.refused[0].words, ["inspect", fact.name()]);
        assert_eq!(cases.refused[1].words.len(), 3, "{fact:?}");
        assert!(cases.accepted.is_empty(), "{fact:?}");
        for case in &cases.refused {
            let words: Vec<&str> = case.words.iter().map(String::as_str).collect();
            let unknown = Refusal("unknown fact".to_string());
            assert_eq!(parse_args(&words), Err(unknown), "{words:?}");
            let batch = format!("os_release\n{}\nos_release\n", words[1..].join(" "));
            assert_eq!(
                parse_batch(batch.as_bytes()),
                Ok(vec![os_release(), BatchEntry::Unknown, os_release()]),
                "{words:?}"
            );
        }
    }
}

#[test]
fn approver_keys_takes_no_argument() {
    assert_eq!(
        parse_args(&["inspect", "approver_keys"]),
        Ok(Command::Inspect {
            fact: Fact::ApproverKeys,
            arguments: Vec::new(),
        })
    );
    assert_eq!(
        parse_args(&["inspect", "approver_keys", "x"]),
        Err(Refusal("approver_keys takes no argument".to_string()))
    );
}

/// The reasons of a refused signed plan are the rows of the refusal table under "The helper." in
/// "Approver-signed plans" of docs/designs/check_library.md, in its order.
#[test]
fn the_signature_reasons_are_the_designs_table() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/designs/check_library.md");
    let design = std::fs::read_to_string(&path).unwrap();
    let section = design
        .split("\n### Approver-signed plans\n")
        .nth(1)
        .and_then(|s| s.split("\n**The helper.**").nth(1))
        .expect("the paragraph The helper. of Approver-signed plans");
    let rows: Vec<&str> = section
        .lines()
        .skip_while(|l| !l.starts_with("| Reason |"))
        .skip(2)
        .take_while(|l| l.starts_with("| `"))
        .filter_map(|l| l.strip_prefix("| `")?.split('`').next())
        .collect();
    assert_eq!(rows, REASONS);
}

#[test]
fn an_accepted_call_keeps_its_fact_and_arguments() {
    for call in [
        &["inspect", "package_version", "openssh-server"][..],
        &["inspect", "config_value", "rsyslog", "$FileCreateMode"],
    ] {
        let Ok(Command::Inspect { fact, arguments }) = parse_args(call) else {
            panic!("refused {call:?}");
        };
        assert_eq!(fact.name(), call[1]);
        assert_eq!(arguments, call[2..]);
    }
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
        parse_args(&["confirm", "ssh", "_p1"]),
        Ok(Command::Confirm {
            kind: Some(Kind::Ssh),
            plan_id: "_p1".to_string()
        })
    );
    assert_eq!(
        parse_args(&["reverse", "ssh"]),
        Ok(Command::Reverse {
            kind: None,
            plan_id: "ssh".to_string()
        })
    );
}

/// `apply cancel` takes the words of `apply` for each step type and is never an `apply`.
#[test]
fn a_cancel_keeps_the_words_of_its_apply() {
    for words in [
        &[common::SSH_STEP, "p1"][..],
        &["account_lock", "admin", "p1", "300"],
        &[common::FW_STEP, "22", "10.0.0.1,::1", "p1", "30"],
    ] {
        let Ok(Command::Apply {
            step,
            words: parameters,
            plan_id,
            delay,
        }) = parse_args(&[&["apply"], words].concat())
        else {
            panic!("refused {words:?}");
        };
        assert_eq!(
            parse_args(&[&["apply", "cancel"], words].concat()),
            Ok(Command::Cancel {
                step,
                words: parameters,
                plan_id,
                delay,
            })
        );
    }
}

#[test]
fn load_tables_takes_no_argument() {
    assert_eq!(parse_args(&["load-tables"]), Ok(Command::LoadTables));
    assert_eq!(
        parse_args(&["load-tables", "x"]),
        Err(Refusal("load-tables takes no argument".to_string()))
    );
    assert_eq!(
        parse_args(&["load_tables"]),
        Err(Refusal("unknown mode".to_string()))
    );
}

#[test]
fn load_ruleset_takes_a_path_or_none() {
    let longest = format!("/{}", "a".repeat(254));
    for path in ["/etc/nftables.conf", "/A-z/0_9.+@:nft", &longest] {
        assert_eq!(
            parse_args(&["load-ruleset", path]),
            Ok(Command::LoadRuleset {
                file: Some(path.to_string())
            })
        );
    }
    assert_eq!(
        parse_args(&["load-ruleset", "none"]),
        Ok(Command::LoadRuleset { file: None })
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

/// A step type that is declared and that the helper does not perform is an unknown one, also with
/// words that fit it.
#[test]
fn a_step_type_that_is_not_performed_is_refused() {
    let unknown = || Refusal("unknown step type".to_string());
    let mut checked = 0;
    for step in StepType::ALL {
        if IMPLEMENTED_STEPS.contains(&step) {
            continue;
        }
        let words: Vec<&str> = match step {
            StepType::AccountLockEmpty | StepType::AccountNologin => vec!["games"],
            StepType::LogfileRestrict => vec!["/var/log/app.log"],
            StepType::FirewallDefaultDrop => vec!["22", "-"],
            _ => step.table().unwrap()[0].split(' ').collect(),
        };
        assert_eq!(step.check_words(&words), Ok(()), "{step:?}");
        assert_eq!(check_step(step, &words), Err(unknown()), "{step:?}");
        let mut call = vec!["apply", step.name()];
        call.extend(&words);
        call.extend(["p1", "300"]);
        assert_eq!(parse_args(&call), Err(unknown()), "{call:?}");
        checked += 1;
    }
    assert_eq!(checked, StepType::ALL.len() - IMPLEMENTED_STEPS.len());
}

#[test]
fn inspect_batch_takes_no_argument() {
    assert_eq!(parse_args(&["inspect", "batch"]), Ok(Command::InspectBatch));
    assert_eq!(
        parse_args(&["inspect", "batch", "x"]),
        Err(Refusal("batch takes no argument".to_string()))
    );
}

fn batch_reason(input: &[u8]) -> String {
    match parse_batch(input) {
        Err(Refusal(reason)) => reason,
        Ok(entries) => panic!("accepted {input:?}: {entries:?}"),
    }
}

/// Each refusal of `parse_batch`, with its exact reason, in the order of the checks.
#[test]
fn the_batch_refusals() {
    let pending = |n: usize| "pending\n".repeat(n).into_bytes();
    let mut too_big = vec![b'a'; 65_537];
    too_big[0] = 0xff;
    let mut over = pending(513);
    over[8] = b' ';
    let cases: [(Vec<u8>, &str); 16] = [
        (Vec::new(), "the batch is empty"),
        (vec![b'x'; 65_537], "the batch is over 65536 bytes"),
        // The size comes before UTF-8.
        (too_big, "the batch is over 65536 bytes"),
        (b"pending\n\xff\n".to_vec(), "the batch is not UTF-8"),
        (pending(513), "the batch is over 512 lines"),
        // The line count comes before a bad line 2.
        (over, "the batch is over 512 lines"),
        (
            b"pending\n\n".to_vec(),
            "batch line 2: the line is not words separated by one space",
        ),
        (
            b"account_state  root\n".to_vec(),
            "batch line 1: the line is not words separated by one space",
        ),
        (
            b"os_release\n pending\n".to_vec(),
            "batch line 2: the line is not words separated by one space",
        ),
        (
            b"pending\r\n".to_vec(),
            "batch line 1: the line is not words separated by one space",
        ),
        (
            b"listening\t22\n".to_vec(),
            "batch line 1: the line is not words separated by one space",
        ),
        (
            b"os_release\nbatch\n".to_vec(),
            "batch line 2: batch cannot nest",
        ),
        (
            b"pending x\n".to_vec(),
            "batch line 1: pending takes no argument",
        ),
        (
            b"os_release\naccount_state\n".to_vec(),
            "batch line 2: account_state takes one account name",
        ),
        (
            b"package_version Vim\n".to_vec(),
            "batch line 1: the package name is not valid",
        ),
        // A refused line 2 comes before a doubled space on line 3.
        (
            b"os_release\nlistening 0\nlistening  22\n".to_vec(),
            "batch line 2: the port is not valid",
        ),
    ];
    for (input, want) in cases {
        assert_eq!(
            batch_reason(&input),
            want,
            "{:?}",
            String::from_utf8_lossy(&input)
        );
    }
    // A doubled space on line 2 comes before a refused line 3.
    assert_eq!(
        batch_reason(b"os_release\nlistening  22\nlistening 0\n"),
        "batch line 2: the line is not words separated by one space"
    );
}

/// A line whose fact is unknown is its own entry, and the lines around it are read.
#[test]
fn an_unknown_fact_is_an_entry() {
    assert_eq!(
        parse_batch(
            b"os_release\nwalk all\nlistening 22\nwalk the disk\nconfig_value faillock deny"
        ),
        Ok(vec![
            BatchEntry::Fact {
                fact: Fact::OsRelease,
                arguments: Vec::new(),
            },
            BatchEntry::Unknown,
            BatchEntry::Fact {
                fact: Fact::Listening,
                arguments: vec!["22".to_string()],
            },
            BatchEntry::Unknown,
            BatchEntry::Fact {
                fact: Fact::ConfigValue,
                arguments: vec!["faillock".to_string(), "deny".to_string()],
            },
        ])
    );
}

/// The words as a line of a batch. `None` when a word is empty, or has a space or a control
/// character: such a word has no line of its own in a batch.
fn batch_line(words: &[String]) -> Option<String> {
    let no_line = |w: &String| w.is_empty() || w.contains([' ', '\n', '\t', '\r']);
    (!words.iter().any(no_line)).then(|| words.join(" "))
}

/// Every refused single `inspect` of a fact that the helper reads is refused in a batch too, with
/// its line, except an id that only the table does not hold.
#[test]
fn a_refused_inspect_is_refused_in_a_batch() {
    for cases in facts::all() {
        let fact = cases.fact;
        let mut refused = 0;
        let mut unknown_ids = 0;
        for case in cases.refused.iter().filter(|_| fact.is_implemented()) {
            let Some(line) = batch_line(&case.words[1..]) else {
                continue;
            };
            let input = format!("pending\n{line}\n");
            let arguments: Vec<&str> = case.words[2..].iter().map(String::as_str).collect();
            if fact.is_unknown_id(&arguments) {
                let entries = parse_batch(input.as_bytes()).unwrap();
                assert_eq!(entries[1], BatchEntry::UnknownId { fact }, "{line:?}");
                unknown_ids += 1;
                continue;
            }
            assert_eq!(
                parse_batch(input.as_bytes()),
                Err(Refusal(format!("batch line 2: {}", case.reason))),
                "{line:?}"
            );
            refused += 1;
        }
        // A dropped case changes a count.
        let want = (cases.counts.refused_in_batch, cases.counts.unknown_ids);
        assert_eq!((refused, unknown_ids), want, "{fact:?}");
    }
}

/// Every accepted single `inspect` is an entry of a batch.
#[test]
fn an_accepted_inspect_is_an_entry_of_a_batch() {
    let read_only = common::accepted_read_only();
    let lines: Vec<String> = read_only.iter().map(|w| w[1..].join(" ")).collect();
    let entries = parse_batch(lines.join("\n").as_bytes()).unwrap();
    assert_eq!(entries.len(), lines.len());
    assert!(entries.iter().all(|e| matches!(e, BatchEntry::Fact { .. })));
}

/// The standard input of a batch: a read error is refused, a long input is cut one byte past the
/// limit.
#[test]
fn read_batch_reads_at_most_one_byte_past_the_limit() {
    struct Failing;
    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed"))
        }
    }
    assert_eq!(
        read_batch(Failing),
        Err(Refusal("the batch cannot be read".to_string()))
    );
    let long = vec![b'x'; 100_000];
    assert_eq!(read_batch(&long[..]).unwrap().len(), 65_537);
    assert_eq!(read_batch(&b"pending\n"[..]).unwrap(), b"pending\n");
}
