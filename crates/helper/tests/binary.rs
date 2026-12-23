//! Runs the built `seawall-helper` on every case of the refused-input list of `common`. Each refused case must exit 64 with no stdout and exactly one stderr line,
//! `seawall-helper: <reason>`. Each accepted case must pass the checks of its words: an accepted
//! `apply`, which gets no standard input here, is then refused with exactly
//! `seawall-helper: refused: signature_missing`, and every other accepted case exits with another
//! code than 64.
//!
//! A case that the helper wrongly accepts runs a command and can change the machine, so the test
//! refuses to run as root unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then it skips the
//! accepted write cases, as the shell test does with `--on-target`. As a normal user, an accepted
//! `confirm` or `reverse` fails at the state folder (exit 1) and changes nothing.
//!
//! `apply` and `apply cancel` also read their standard input: empty input, a long input, a
//! malformed block and a block with no signature are refused with exit 64 and one line
//! `seawall-helper: refused: <reason>`, before anything else, as any user.
//!
//! `inspect batch` prints each fact as a single `inspect` of it does, behind its header, gives an
//! unknown fact status 64 and goes on, and refuses an oversize batch, too many lines or a bad line
//! with exit 64, one stderr line and no stdout. A batch of 512 lines ends with no entry skipped.

#![cfg(target_os = "linux")]

mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};

use protocol::batch::{EntryStatus, parse_output};
use protocol::facts::Fact;
use protocol::plan_block::PlanBlock;
use protocol::steps::StepType;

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
        // An apply passed its word checks when the next check, the signature, refuses it.
        let passed = if words[0] == "apply" {
            out.status.code() == Some(64)
                && out.stderr
                    == b"seawall-helper: refused: signature_missing
"
        } else {
            out.status.code().is_some() && out.status.code() != Some(64)
        };
        if !passed {
            failed.push(format!(
                "{words:?}: exit {:?}, stderr {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Runs `apply` with these bytes on its standard input.
fn apply_with(words: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seawall-helper"))
        .arg("apply")
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the helper starts");
    let mut stdin = child.stdin.take().unwrap();
    // The helper stops reading after 8193 bytes, and a refused input can end it first.
    let _ = stdin.write_all(input);
    drop(stdin);
    child.wait_with_output().expect("the helper ends")
}

#[test]
fn the_binary_refuses_a_bad_signed_plan() {
    write_cases_run();
    let block = PlanBlock {
        target: "web-1".to_string(),
        host_key: format!("SHA256:{}", "A".repeat(43)),
        plan_id: "p1".to_string(),
        step: StepType::SshDisablePasswordLogin,
        args: Vec::new(),
        guard: Some(300),
        not_after: 1_766_136_600,
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
    }
    .to_bytes()
    .unwrap();
    let words = ["ssh_disable_password_login", "p1", "300"];
    let cancel = [&["cancel"], &words[..]].concat();
    let cases: [(&str, Vec<u8>); 4] = [
        ("signature_missing", Vec::new()),
        ("plan_malformed", vec![b'x'; 8193]),
        ("plan_malformed", b"seawall-plan 1\ntarget web-1\n".to_vec()),
        ("signature_missing", block),
    ];
    for (reason, input) in cases {
        for words in [&words[..], &cancel] {
            let out = apply_with(words, &input);
            assert_eq!(out.status.code(), Some(64), "{reason} {words:?}");
            assert!(out.stdout.is_empty(), "{reason} {words:?}");
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("seawall-helper: refused: {reason}\n")
            );
        }
    }
}

/// An `apply` with empty standard input is refused with `signature_missing`, as any user.
#[test]
fn an_apply_with_empty_input_is_signature_missing() {
    write_cases_run();
    let out = apply_with(&["ssh_disable_password_login", "p1"], b"");
    assert_eq!(out.status.code(), Some(64));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"seawall-helper: refused: signature_missing
"
    );
}

/// Runs `inspect batch` with these bytes on its standard input.
fn batch_with(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seawall-helper"))
        .args(["inspect", "batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the helper starts");
    let mut stdin = child.stdin.take().unwrap();
    // The helper stops reading after 65,537 bytes.
    let _ = stdin.write_all(input);
    drop(stdin);
    child.wait_with_output().expect("the helper ends")
}

/// The entries of a batch's output, each checked against its header.
fn entries(out: &[u8]) -> Vec<(EntryStatus, Vec<u8>)> {
    parse_output(out)
        .expect("the framing")
        .into_iter()
        .map(|e| (e.status, e.bytes.to_vec()))
        .collect()
}

/// The entry that a single `inspect` of these words gives: its status and its stdout or stderr
/// line, without the line feed.
fn single(words: &[&str]) -> (EntryStatus, Vec<u8>) {
    let words: Vec<String> = std::iter::once("inspect")
        .chain(words.iter().copied())
        .map(str::to_string)
        .collect();
    let out = run(&words);
    let (status, bytes) = match out.status.code() {
        Some(0) => (EntryStatus::Ok, out.stdout),
        Some(1) => (EntryStatus::Cannot, out.stderr),
        Some(64) => (EntryStatus::Refused, out.stderr),
        other => panic!("{words:?}: exit {other:?}"),
    };
    let bytes = bytes
        .strip_suffix(b"\n")
        .expect("a final line feed")
        .to_vec();
    (status, bytes)
}

#[test]
fn a_batch_prints_each_fact_as_a_single_inspect_does() {
    write_cases_run();
    let out = batch_with(b"os_release\naccount_state root\npending\n");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let got = entries(&out.stdout);
    assert_eq!(
        got,
        [
            single(&["os_release"]),
            single(&["account_state", "root"]),
            single(&["pending"]),
        ]
    );
    assert_eq!(got[0].0, EntryStatus::Ok);
}

/// Each fact on the packages, alone and in a batch, on the files of this machine. On a machine with
/// dpkg the packages are those of `dpkg-query`.
#[test]
fn the_package_facts_of_this_machine() {
    write_cases_run();
    let out = batch_with(b"package_versions\napt_sources\n");
    assert_eq!(out.status.code(), Some(0));
    let facts = [Fact::PackageVersions, Fact::AptSources];
    let got = entries(&out.stdout);
    assert_eq!(got, facts.map(|fact| single(&[fact.name()])));
    for (fact, (status, bytes)) in facts.iter().zip(&got) {
        assert!(bytes.len() < fact.max_output(), "{fact:?}");
        assert_eq!(*status == EntryStatus::Ok, {
            let text = String::from_utf8(bytes.clone()).unwrap();
            fact.can_print(&text)
        });
        let out = run(&["inspect", fact.name(), "extra"].map(str::to_string));
        assert_eq!(out.status.code(), Some(64), "{fact:?}");
    }
    let format = "-f=${Package} ${Architecture} ${Version} ${source:Package} ${source:Version} \
                  ${db:Status-Status}\n";
    let Ok(out) = Command::new("dpkg-query").args(["-W", format]).output() else {
        return;
    };
    assert!(out.status.success());
    let mut want: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.ends_with(" not-installed") && !l.ends_with(" config-files"))
        .collect();
    want.sort_by_key(|line| line.split(' ').take(2).collect::<Vec<_>>());
    let value = String::from_utf8(got[0].1.clone()).unwrap();
    assert_eq!(value.lines().collect::<Vec<_>>(), want);
}

/// `/bin` is a link to `/usr/bin` on both distributions. The helper prints the link and not the
/// folder behind it.
#[test]
fn a_link_is_printed_as_a_link() {
    write_cases_run();
    let link = std::fs::symlink_metadata("/bin").unwrap();
    assert!(link.is_symlink(), "/bin is no link on this machine");
    let (status, bytes) = single(&["glob_meta", "bin_dirs"]);
    assert_eq!(status, EntryStatus::Ok);
    let value = String::from_utf8(bytes.clone()).unwrap();
    let lines: Vec<&str> = value.lines().collect();
    assert!(lines.contains(&"/bin link 0777 root root"), "{value}");
    assert!(
        lines.iter().any(|l| l.starts_with("/usr/bin directory ")),
        "{value}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("/bin directory")),
        "{value}"
    );
    let out = batch_with(b"glob_meta bin_dirs\nfile_meta passwd\n");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        entries(&out.stdout),
        [(status, bytes), single(&["file_meta", "passwd"])]
    );
}

#[test]
fn an_unknown_fact_in_a_batch_is_status_64() {
    write_cases_run();
    let out = batch_with(b"os_release\nscan\nos_release");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let got = entries(&out.stdout);
    let os = single(&["os_release"]);
    assert_eq!(
        got,
        [
            os.clone(),
            (
                EntryStatus::Refused,
                b"seawall-helper: unknown fact".to_vec()
            ),
            os,
        ]
    );
    assert_eq!(single(&["scan"]), got[1]);
}

/// A batch of every fact that is only declared gives each its own refused entry.
#[test]
fn a_declared_fact_in_a_batch_is_status_64() {
    write_cases_run();
    let declared = Fact::ALL.iter().filter(|f| !f.is_implemented());
    let names: Vec<&str> = declared.map(|f| f.name()).collect();
    let out = batch_with(format!("{}\nos_release\n", names.join("\n")).as_bytes());
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let unknown = b"seawall-helper: unknown fact".to_vec();
    let mut want = vec![(EntryStatus::Refused, unknown); names.len()];
    want.push(single(&["os_release"]));
    assert_eq!(entries(&out.stdout), want);
}

/// An id that the helper's table does not hold gets the answer of a single `inspect` in its own
/// entry, and the entries around it are read.
#[test]
fn an_unknown_id_in_a_batch_is_status_64() {
    write_cases_run();
    let out = batch_with(b"os_release\nfile_meta nologin\nglob_meta nologin\nos_release");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let os = single(&["os_release"]);
    let path = single(&["file_meta", "nologin"]);
    let glob = single(&["glob_meta", "nologin"]);
    assert_eq!(
        path,
        (
            EntryStatus::Refused,
            b"seawall-helper: the path id is not valid".to_vec()
        )
    );
    assert_eq!(entries(&out.stdout), [os.clone(), path, glob, os.clone()]);
    let out = batch_with(b"config_value faillock later\npam_stack later\nos_release");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let key = single(&["config_value", "faillock", "later"]);
    let service = single(&["pam_stack", "later"]);
    assert_eq!(
        key,
        (
            EntryStatus::Refused,
            b"seawall-helper: the file id with its key is not valid".to_vec()
        )
    );
    assert_eq!(entries(&out.stdout), [key, service, os]);
}

#[test]
fn the_binary_refuses_a_bad_batch() {
    write_cases_run();
    let mut long = "os_release\n".repeat(6000).into_bytes();
    long.truncate(65_537);
    let cases: [(&str, Vec<u8>); 5] = [
        ("the batch is over 65536 bytes", long),
        (
            "the batch is over 512 lines",
            "pending\n".repeat(513).into_bytes(),
        ),
        ("the batch is empty", Vec::new()),
        (
            "batch line 2: the port is not valid",
            b"os_release\nlistening 0\nlistening  22\n".to_vec(),
        ),
        ("batch line 1: batch cannot nest", b"batch\n".to_vec()),
    ];
    for (reason, input) in cases {
        let out = batch_with(&input);
        assert_eq!(out.status.code(), Some(64), "{reason}");
        assert!(out.stdout.is_empty(), "{reason}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("seawall-helper: {reason}\n")
        );
    }
    let out = run(&["inspect".to_string(), "batch".to_string(), "x".to_string()]);
    assert_eq!(out.status.code(), Some(64));
    assert_eq!(out.stderr, b"seawall-helper: batch takes no argument\n");
}

/// 512 reads of a file finish well inside the deadline: no entry is skipped.
#[test]
fn a_full_batch_finishes_before_the_deadline() {
    write_cases_run();
    let out = batch_with("os_release\n".repeat(512).as_bytes());
    assert_eq!(out.status.code(), Some(0));
    let got = entries(&out.stdout);
    assert_eq!(got.len(), 512);
    assert!(got.iter().all(|e| e == &got[0] && e.0 == EntryStatus::Ok));
}
