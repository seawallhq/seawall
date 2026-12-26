//! Tests of the record: the line format, the chain, rotation, reopening, failed writes, the
//! version of each line, and the fixed samples in `tests/sample/v1/`, `tests/sample/mixed/`,
//! `tests/sample/v3/` and `tests/sample/v4/`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::{
    Error, Event, Kind, REASONS, Snapshot, State, VERSION, Writer, ZERO_FINGERPRINT, fingerprint,
    read_all, read_chain, verify_chain,
};
use serde_json::{Value, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A folder of its own under the system temporary folder, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("evidence-chain-tests-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    /// The record directory inside the folder.
    fn record(&self) -> PathBuf {
        self.0.join("record")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn event(target: &str) -> Event {
    Event {
        version: VERSION,
        installation: "inst-1".into(),
        time: "2026-12-17T10:00:00Z".into(),
        corr: Some("c-1".into()),
        kind: Kind::Check,
        component: Some("gateway".into()),
        target: Some(target.into()),
        action: None,
        inputs: json!({"step": "ssh", "port": 22}),
        outputs: json!(["x"]),
        state: Some(State::Finding),
    }
}

fn file(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("evidence-{n:06}.jsonl"))
}

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .split_inclusive('\n')
        .map(str::to_string)
        .collect()
}

/// Writes three lines into one file and returns the record directory.
fn three_lines(tmp: &TempDir) -> PathBuf {
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    for target in ["host-a", "host-b", "host-c"] {
        w.append(&event(target)).unwrap();
    }
    dir
}

#[test]
fn line_has_keys_in_order_no_whitespace_and_one_line_feed() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let fp = w.append(&event("host-a")).unwrap();
    let expected = concat!(
        r#"{"v":5,"installation":"inst-1","seq":1,"time":"2026-12-17T10:00:00Z","corr":"c-1","#,
        r#""kind":"check","component":"gateway","target":"host-a","action":null,"#,
        r#""inputs":{"port":22,"step":"ssh"},"outputs":["x"],"state":"finding","#,
        r#""prev":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        "\n"
    );
    let written = fs::read_to_string(file(&dir, 1)).unwrap();
    assert_eq!(written, expected);
    assert_eq!(fp, fingerprint(expected.trim_end_matches('\n')));
}

#[test]
fn clean_chain_verifies_and_returns_the_last_fingerprint() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    assert!(matches!(verify_chain(&dir), Err(Error::Io(_))));
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    assert_eq!(verify_chain(&dir).unwrap(), ZERO_FINGERPRINT);
    assert!(read_all(&dir).unwrap().is_empty());
    let mut last = String::new();
    for target in ["host-a", "host-b", "host-c"] {
        last = w.append(&event(target)).unwrap();
    }
    assert_eq!(verify_chain(&dir).unwrap(), last);
    let values = read_all(&dir).unwrap();
    assert_eq!(values.len(), 3);
    assert_eq!(values[2]["seq"], 3);
    assert_eq!(values[1]["target"], "host-b");
}

#[test]
fn edited_line_fails() {
    let tmp = TempDir::new();
    let dir = three_lines(&tmp);
    let path = file(&dir, 1);
    let mut l = lines(&path);
    l[1] = l[1].replace("host-b", "host-x");
    fs::write(&path, l.concat()).unwrap();
    let err = verify_chain(&dir).unwrap_err();
    assert!(matches!(&err, Error::BrokenChain { line: 3, .. }), "{err}");
}

#[test]
fn removed_line_fails() {
    let tmp = TempDir::new();
    let dir = three_lines(&tmp);
    let path = file(&dir, 1);
    let mut l = lines(&path);
    l.remove(1);
    fs::write(&path, l.concat()).unwrap();
    let err = verify_chain(&dir).unwrap_err();
    assert!(matches!(&err, Error::BrokenChain { line: 2, .. }), "{err}");
}

#[test]
fn swapped_lines_fail() {
    let tmp = TempDir::new();
    let dir = three_lines(&tmp);
    let path = file(&dir, 1);
    let mut l = lines(&path);
    l.swap(0, 1);
    fs::write(&path, l.concat()).unwrap();
    let err = verify_chain(&dir).unwrap_err();
    assert!(matches!(&err, Error::BrokenChain { line: 1, .. }), "{err}");
}

#[test]
fn chain_continues_across_two_files_and_after_reopen() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    // A limit of one byte puts each line into a file of its own.
    let mut w = Writer::open(&dir, 1).unwrap();
    let first = w.append(&event("host-a")).unwrap();
    let second = w.append(&event("host-b")).unwrap();
    drop(w);
    assert_eq!(lines(&file(&dir, 1)).len(), 1);
    let second_file = lines(&file(&dir, 2));
    assert_eq!(second_file.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(&second_file[0]).unwrap();
    assert_eq!(parsed["prev"], first.as_str());
    assert_eq!(parsed["seq"], 2);
    assert_eq!(verify_chain(&dir).unwrap(), second);

    // A writer opened again goes on from the last line.
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let third = w.append(&event("host-c")).unwrap();
    let l = lines(&file(&dir, 2));
    assert_eq!(l.len(), 2);
    let parsed: serde_json::Value = serde_json::from_str(&l[1]).unwrap();
    assert_eq!(parsed["prev"], second.as_str());
    assert_eq!(parsed["seq"], 3);
    assert_eq!(verify_chain(&dir).unwrap(), third);
}

#[test]
fn state_that_the_kind_does_not_allow_writes_nothing() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let mut intent = event("host-a");
    intent.kind = Kind::Intent;
    assert!(matches!(
        w.append(&intent),
        Err(Error::StateNotAllowed {
            version: VERSION,
            kind: Kind::Intent,
            state: Some(State::Finding)
        })
    ));
    let mut check = event("host-a");
    check.state = None;
    assert!(matches!(
        w.append(&check),
        Err(Error::StateNotAllowed { .. })
    ));
    let mut outcome = event("host-a");
    outcome.kind = Kind::Outcome;
    assert!(matches!(
        w.append(&outcome),
        Err(Error::StateNotAllowed { .. })
    ));
    assert!(!file(&dir, 1).exists());
    assert!(read_all(&dir).unwrap().is_empty());

    intent.state = None;
    let fp = w.append(&intent).unwrap();
    assert_eq!(verify_chain(&dir).unwrap(), fp);
}

#[test]
fn failed_write_returns_an_error_and_the_chain_goes_on() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let good = w.append(&event("host-a")).unwrap();

    // A regular file in place of the directory makes the open fail, even for root.
    let aside = tmp.0.join("aside");
    fs::rename(&dir, &aside).unwrap();
    fs::write(&dir, b"not a directory").unwrap();
    assert!(w.append(&event("host-b")).is_err());

    fs::remove_file(&dir).unwrap();
    fs::rename(&aside, &dir).unwrap();
    w.append(&event("host-c")).unwrap();
    let values = read_all(&dir).unwrap();
    assert_eq!(values.len(), 2);
    assert_eq!(values[1]["seq"], 2);
    assert_eq!(values[1]["prev"], good.as_str());
    assert_eq!(values[1]["target"], "host-c");
    verify_chain(&dir).unwrap();
}

/// The names and the bytes of the files in a folder, or `None` when there is no folder.
fn content(dir: &Path) -> Option<Vec<(PathBuf, Vec<u8>)>> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .ok()?
        .map(|entry| entry.unwrap().path())
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect();
    files.sort();
    Some(files)
}

/// Copies the files of a record into a new folder.
fn copy(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for path in evidence::record_files(from).unwrap() {
        fs::copy(&path, to.join(path.file_name().unwrap())).unwrap();
    }
}

/// A new record with lines of these targets.
fn new_record(dir: &Path, max_bytes: u64, targets: &[&str]) {
    let mut w = Writer::open(dir, max_bytes).unwrap();
    for target in targets {
        w.append(&event(target)).unwrap();
    }
}

/// The file sizes of the tests with another record: one keeps one file, and the other starts a new
/// file for each line.
const SIZES: [u64; 2] = [1 << 20, 1];

#[test]
fn another_record_at_the_path_gets_no_line() {
    for max_bytes in SIZES {
        for other in ["empty", "older", "whole", "foreign", "missing"] {
            let tmp = TempDir::new();
            let dir = tmp.record();
            let mut w = Writer::open(&dir, max_bytes).unwrap();
            w.append(&event("host-a")).unwrap();
            let there = tmp.0.join("other");
            match other {
                "empty" => fs::create_dir(&there).unwrap(),
                "older" => copy(&dir, &there),
                "foreign" => new_record(&there, max_bytes, &["x", "y"]),
                _ => {}
            }
            w.append(&event("host-b")).unwrap();
            if other == "whole" {
                copy(&dir, &there);
            }

            let aside = tmp.0.join("aside");
            let right = content(&dir);
            fs::rename(&dir, &aside).unwrap();
            if other != "missing" {
                fs::rename(&there, &dir).unwrap();
            }
            let before = content(&dir);
            for _ in 0..2 {
                let result = w.append(&event("host-c"));
                assert!(matches!(result, Err(Error::Io(_))), "{other}: {result:?}");
                assert_eq!(content(&dir), before, "{other}");
            }

            if other != "missing" {
                fs::rename(&dir, &there).unwrap();
            }
            fs::rename(&aside, &dir).unwrap();
            assert_eq!(content(&dir), right, "{other}");
            let last = w.append(&event("host-c")).unwrap();
            assert_eq!(verify_chain(&dir).unwrap(), last, "{other}");
            drop(w);
            let mut w = Writer::open(&dir, max_bytes).unwrap();
            let last = w.append(&event("host-d")).unwrap();
            assert_eq!(verify_chain(&dir).unwrap(), last, "{other}");
            assert_eq!(read_all(&dir).unwrap().len(), 4, "{other}");
        }
    }
}

#[test]
fn another_file_in_the_folder_gets_no_line() {
    for max_bytes in SIZES {
        for change in ["replaced", "removed", "overwritten", "longer"] {
            let tmp = TempDir::new();
            let dir = tmp.record();
            let mut w = Writer::open(&dir, max_bytes).unwrap();
            w.append(&event("host-a")).unwrap();
            let older = tmp.0.join("older");
            fs::copy(file(&dir, 1), &older).unwrap();
            w.append(&event("host-b")).unwrap();
            let last_file = evidence::record_files(&dir).unwrap().pop().unwrap();
            let right = fs::read(&last_file).unwrap();
            let aside = tmp.0.join("aside");
            match change {
                "replaced" => {
                    fs::rename(&last_file, &aside).unwrap();
                    fs::copy(&aside, &last_file).unwrap();
                }
                "removed" => fs::rename(&last_file, &aside).unwrap(),
                "overwritten" => {
                    // The files of one line have the same length, so the copy has none.
                    if max_bytes == 1 {
                        fs::write(&older, b"").unwrap();
                    }
                    fs::copy(&older, &last_file).map(|_| ()).unwrap();
                }
                _ => OpenOptions::new()
                    .append(true)
                    .open(&last_file)
                    .unwrap()
                    .write_all(br#"{"v":5,"insta"#)
                    .unwrap(),
            }
            let before = content(&dir);
            assert!(w.append(&event("host-c")).is_err(), "{change}");
            assert_eq!(content(&dir), before, "{change}");

            // A new writer cuts the start of a line. Otherwise the right file comes back.
            match change {
                "longer" => {
                    w = Writer::open(&dir, max_bytes).unwrap();
                    assert_eq!(fs::read(&last_file).unwrap(), right);
                }
                "overwritten" => fs::write(&last_file, &right).unwrap(),
                _ => fs::rename(&aside, &last_file).unwrap(),
            }
            let last = w.append(&event("host-c")).unwrap();
            assert_eq!(verify_chain(&dir).unwrap(), last, "{change}");
        }
    }
}

#[test]
fn a_record_with_no_line_takes_no_other_record() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let aside = tmp.0.join("aside");
    fs::rename(&dir, &aside).unwrap();
    new_record(&dir, 1 << 20, &["x"]);
    let before = content(&dir);
    assert!(w.append(&event("host-a")).is_err());
    assert_eq!(content(&dir), before);

    // The same with the foreign file in the folder of the writer.
    let there = tmp.0.join("other");
    fs::rename(&dir, &there).unwrap();
    fs::rename(&aside, &dir).unwrap();
    fs::copy(file(&there, 1), file(&dir, 1)).unwrap();
    let before = content(&dir);
    assert!(w.append(&event("host-a")).is_err());
    assert_eq!(content(&dir), before);
    assert!(w.check().is_err());
    assert!(w.check_for_read().is_err());

    fs::remove_file(file(&dir, 1)).unwrap();
    let last = w.append(&event("host-a")).unwrap();
    assert_eq!(verify_chain(&dir).unwrap(), last);
}

#[test]
fn a_next_file_that_the_writer_did_not_make_is_refused() {
    for max_bytes in SIZES {
        for bytes in [&b""[..], b"another program"] {
            let tmp = TempDir::new();
            let dir = tmp.record();
            let mut w = Writer::open(&dir, max_bytes).unwrap();
            w.append(&event("host-a")).unwrap();
            fs::write(file(&dir, 2), bytes).unwrap();
            let before = content(&dir);
            for _ in 0..2 {
                assert!(w.append(&event("host-b")).is_err(), "{max_bytes}");
                assert_eq!(content(&dir), before, "{max_bytes}");
            }
            for result in [w.check(), w.check_for_read()] {
                let error = result.unwrap_err().to_string();
                let way_back = "evidence-000002.jsonl: move it out of the record folder";
                assert!(error.contains(way_back), "{error}");
                assert!(error.contains("Do not restart the gateway"), "{error}");
            }

            // A second writer made both, so its file is not one to move out.
            let right = fs::read(file(&dir, 1)).unwrap();
            fs::write(file(&dir, 1), [&right[..], b"more\n"].concat()).unwrap();
            for result in [w.check(), w.check_for_read()] {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("changed the last record file"), "{error}");
            }
            fs::write(file(&dir, 1), right).unwrap();
            fs::remove_file(file(&dir, 2)).unwrap();
            let last = w.append(&event("host-b")).unwrap();
            assert_eq!(verify_chain(&dir).unwrap(), last);
        }
    }
}

#[test]
fn torn_tail_is_removed_on_open() {
    let tmp = TempDir::new();
    let dir = three_lines(&tmp);
    let path = file(&dir, 1);
    let before = fs::read(&path).unwrap();
    let last = verify_chain(&dir).unwrap();
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(br#"{"v":1,"installation":"ins"#).unwrap();
    drop(f);
    assert!(matches!(
        verify_chain(&dir),
        Err(Error::Malformed { line: 4, .. })
    ));

    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    w.append(&event("host-d")).unwrap();
    let values = read_all(&dir).unwrap();
    assert_eq!(values.len(), 4);
    assert_eq!(values[3]["seq"], 4);
    assert_eq!(values[3]["prev"], last.as_str());
    verify_chain(&dir).unwrap();
}

#[test]
fn empty_last_file_is_accepted_and_continued() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    w.append(&event("host-a")).unwrap();
    let last = w.append(&event("host-b")).unwrap();
    drop(w);
    fs::write(file(&dir, 2), b"").unwrap();
    assert_eq!(read_all(&dir).unwrap().len(), 2);
    assert_eq!(verify_chain(&dir).unwrap(), last);

    // A file with nothing to cut can be read-only.
    fs::set_permissions(file(&dir, 1), fs::Permissions::from_mode(0o400)).unwrap();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let fp = w.append(&event("host-c")).unwrap();
    let l = lines(&file(&dir, 2));
    assert_eq!(l.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(&l[0]).unwrap();
    assert_eq!(parsed["seq"], 3);
    assert_eq!(parsed["prev"], last.as_str());
    assert_eq!(verify_chain(&dir).unwrap(), fp);
}

#[test]
fn float_in_outputs_verifies_and_reopens() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let mut e = event("host-a");
    // Without serde_json's float_roundtrip feature, this value parses one ULP off and prints
    // differently, so the rebuilt line would not match the written one.
    e.outputs = json!({"duration": 985.6906946328695, "ratio": 0.1});
    let first = w.append(&e).unwrap();
    drop(w);
    assert_eq!(verify_chain(&dir).unwrap(), first);
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let second = w.append(&e).unwrap();
    assert_eq!(verify_chain(&dir).unwrap(), second);
}

#[test]
fn open_creates_nested_missing_directories() {
    let tmp = TempDir::new();
    let dir = tmp.record().join("a").join("b");
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let fp = w.append(&event("host-a")).unwrap();
    assert_eq!(verify_chain(&dir).unwrap(), fp);
}

/// The fixed samples under `tests/sample/`, which `scripts/verify_chain.py` also reads.
fn sample_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("sample")
}

fn blessing() -> bool {
    std::env::var("EVIDENCE_BLESS").as_deref() == Ok("1")
}

/// The record files of `dir`, by name, in order.
fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The bytes of the record files of `dir`, one after the other.
fn concatenated(dir: &Path) -> Vec<u8> {
    file_names(dir)
        .iter()
        .flat_map(|name| fs::read(dir.join(name)).unwrap())
        .collect()
}

/// The size limit of the samples: the fifth line no longer fits, so it goes into the second file.
const SAMPLE_MAX_BYTES: u64 = 1420;

/// The seven events of the version 1 sample, each of version 1: one of each kind, a `null` and a string `target`, a string
/// with a quote, a backslash, a line feed and non-ASCII characters, nested objects and arrays, an
/// integer and a float.
fn v1_sample_events() -> Vec<Event> {
    let base = |time: &str, kind: Kind, state: Option<State>| Event {
        version: 1,
        installation: "inst-sample".into(),
        time: time.into(),
        corr: Some("corr-1".into()),
        kind,
        component: Some("gateway".into()),
        target: Some("host-a".into()),
        action: None,
        inputs: json!({}),
        outputs: json!({}),
        state,
    };
    let mut check = base("2026-12-17T10:00:00Z", Kind::Check, Some(State::Finding));
    check.inputs = json!({"check": "ssh-password-login", "port": 22});
    check.outputs = json!({
        "banner": "Say \"hi\" to C:\\srv\nnext line, café ünïcode ✓",
        "duration": 0.25,
    });
    let mut approval = base("2026-12-17T10:01:00Z", Kind::Approval, None);
    approval.component = Some("ui".into());
    approval.target = None;
    approval.inputs = json!({"plan": {"id": "plan-1", "actions": ["disable-password-login"]}});
    approval.outputs = json!({"approver": "operator"});
    let mut intent = base("2026-12-17T10:02:00Z", Kind::Intent, None);
    intent.action = Some("disable-password-login".into());
    intent.inputs = json!({"plan": "plan-1", "steps": [1, 2, [3, {"deep": true}]]});
    let mut placed = base("2026-12-17T10:02:01Z", Kind::Placed, None);
    placed.component = Some("helper".into());
    placed.action = Some("disable-password-login".into());
    placed.outputs = json!({"saved": "/var/lib/seawall/saved/1", "timer": null});
    let mut outcome = base("2026-12-17T10:02:05Z", Kind::Outcome, Some(State::Applied));
    outcome.action = Some("disable-password-login".into());
    outcome.outputs = json!({"exit": 0, "ratio": 1.5});
    let mut removed = base("2026-12-17T10:03:00Z", Kind::Removed, None);
    removed.component = Some("helper".into());
    removed.action = Some("disable-password-login".into());
    removed.outputs = json!(["timer"]);
    let mut refusal = base("2026-12-17T10:04:00Z", Kind::Refusal, None);
    refusal.corr = None;
    refusal.target = Some("host-b".into());
    refusal.outputs = json!({"reason": "target not in the inventory"});
    vec![check, approval, intent, placed, outcome, removed, refusal]
}

/// The version 1 sample written by the crate: a writer with the sample's size limit writes the
/// seven version 1 events into exactly the files of `tests/sample/v1/record`, byte for byte, and
/// its last fingerprint is in `tests/sample/v1/last-fingerprint`.
///
/// The version 1 sample is frozen: no run rewrites it, also not under `EVIDENCE_BLESS=1`.
#[test]
fn v1_sample_written_by_the_crate() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, SAMPLE_MAX_BYTES).unwrap();
    let mut last = String::new();
    for e in v1_sample_events() {
        last = w.append(&e).unwrap();
    }
    drop(w);
    let names = file_names(&dir);
    assert_eq!(names, ["evidence-000001.jsonl", "evidence-000002.jsonl"]);

    let sample = sample_dir().join("v1");
    for name in &names {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            fs::read(sample.join("record").join(name)).unwrap(),
            "{name} differs from the version 1 sample"
        );
    }
    assert_eq!(
        fs::read_to_string(sample.join("last-fingerprint")).unwrap(),
        format!("{last}\n")
    );
}

/// The version 1 sample verified by the crate: `verify_chain` on `tests/sample/v1/record`
/// returns the fingerprint in `tests/sample/v1/last-fingerprint`.
#[test]
fn v1_sample_verified_by_the_crate() {
    let sample = sample_dir().join("v1");
    let expected = fs::read_to_string(sample.join("last-fingerprint")).unwrap();
    assert_eq!(
        verify_chain(sample.join("record")).unwrap(),
        expected.trim_end_matches('\n')
    );
}

/// `read_chain` on the version 1 sample passes the lines of `read_all` to its function, in
/// order, and returns the fingerprint of `verify_chain`.
#[test]
fn read_chain_agrees_with_read_all_and_verify_chain_on_the_sample() {
    let record = sample_dir().join("v1").join("record");
    let mut seen = Vec::new();
    let fp = read_chain(&record, |line| seen.push(line)).unwrap();
    assert_eq!(seen, read_all(&record).unwrap());
    assert_eq!(seen.len(), 7);
    assert_eq!(fp, verify_chain(&record).unwrap());

    let tmp = TempDir::new();
    let dir = tmp.record();
    fs::create_dir_all(&dir).unwrap();
    let mut calls = 0;
    assert_eq!(read_chain(&dir, |_| calls += 1).unwrap(), ZERO_FINGERPRINT);
    assert_eq!(calls, 0);
}

/// The version 2 events that the mixed sample appends to the version 1 sample: one of each new
/// kind, an `outcome` with each new state, and a `check` and an `approval` with version 2
/// fields in `outputs`.
fn mixed_sample_events() -> Vec<Event> {
    let base = |time: &str, kind: Kind, state: Option<State>| Event {
        version: 2,
        installation: "inst-sample".into(),
        time: time.into(),
        corr: Some("corr-2".into()),
        kind,
        component: Some("gateway".into()),
        target: Some("host-a".into()),
        action: None,
        inputs: json!({}),
        outputs: json!({}),
        state,
    };
    let mut run = base("2026-12-18T09:00:00Z", Kind::Run, None);
    run.target = None;
    run.outputs = json!({"phase": "started", "targets": ["host-a"], "profiles": ["baseline"]});
    let mut read = base("2026-12-18T09:00:01Z", Kind::Read, None);
    read.outputs = json!({
        "fact": "sshd_config",
        "argument": "PasswordAuthentication",
        "status": "ok",
        "value": "no",
    });
    let mut check = base("2026-12-18T09:00:02Z", Kind::Check, Some(State::Clean));
    check.outputs = json!({
        "profile": "baseline",
        "reads": [9],
        "results": [],
        "reason": null,
        "exceptions": [],
        "uncovered_items": [],
    });
    let mut exception = base("2026-12-18T09:01:00Z", Kind::Exception, None);
    exception.action = Some("add".into());
    exception.inputs = json!({
        "check": "ssh-password-login",
        "items": ["*"],
        "reason": "Kiosk host, replaced next quarter.",
        "expires": "2027-03-31",
        "by": "alice",
    });
    let mut data_import = base("2026-12-18T09:02:00Z", Kind::DataImport, None);
    data_import.target = Some("debian-13".into());
    data_import.action = Some("import".into());
    data_import.inputs = json!({"generation": "2026-12-18T09-02-00Z"});
    data_import.outputs = json!({
        "url": "https://example.org/feed.json",
        "sha256": "0".repeat(64),
        "fetch_time": "2026-12-18T09:02:00Z",
        "feed_time": null,
        "data_time": "2026-12-18T00:00:00Z",
        "entries": 3,
        "form_version": 1,
    });
    let mut approval = base("2026-12-18T09:03:00Z", Kind::Approval, None);
    approval.component = Some("ui".into());
    approval.outputs = json!({
        "approver": "alice",
        "key_id": "alice-laptop",
        "key_fingerprint": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "block_sha256": "1".repeat(64),
        "signature": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
        "watch_hours": 24,
    });
    let outcome = |time: &str, state: State| {
        let mut e = base(time, Kind::Outcome, Some(state));
        e.action = Some("apply".into());
        e
    };
    vec![
        run,
        read,
        check,
        exception,
        data_import,
        approval,
        outcome("2026-12-18T09:04:00Z", State::NotStarted),
        outcome("2026-12-18T09:05:00Z", State::WatchPassed),
        outcome("2026-12-18T09:06:00Z", State::WatchFailed),
    ]
}

/// The file names of the mixed sample.
const MIXED_FILES: [&str; 5] = [
    "evidence-000001.jsonl",
    "evidence-000002.jsonl",
    "evidence-000003.jsonl",
    "evidence-000004.jsonl",
    "evidence-000005.jsonl",
];

/// The mixed sample written by the crate: a writer opened on a copy of the version 1
/// sample, with the sample's size limit, appends the version 2 events of the mixed sample. The
/// files are exactly those of `tests/sample/mixed/record`, byte for byte, and the last fingerprint
/// is in `tests/sample/mixed/last-fingerprint`.
///
/// The version 1 sample is a byte prefix of the mixed record, checked before anything else. The
/// mixed sample is frozen: no run rewrites it, also not under `EVIDENCE_BLESS=1`.
#[test]
fn mixed_sample_written_by_the_crate() {
    let v1 = sample_dir().join("v1").join("record");
    let tmp = TempDir::new();
    let dir = tmp.record();
    fs::create_dir_all(&dir).unwrap();
    for name in file_names(&v1) {
        fs::copy(v1.join(&name), dir.join(&name)).unwrap();
    }
    let mut w = Writer::open(&dir, SAMPLE_MAX_BYTES).unwrap();
    let mut last = String::new();
    for e in mixed_sample_events() {
        last = w.append(&e).unwrap();
    }
    drop(w);
    let names = file_names(&dir);
    assert_eq!(names, MIXED_FILES);

    // The version 1 part is unchanged: the first file is equal, and the second starts with the
    // bytes of the version 1 sample's second file.
    let first = "evidence-000001.jsonl";
    let second = "evidence-000002.jsonl";
    assert_eq!(
        fs::read(dir.join(first)).unwrap(),
        fs::read(v1.join(first)).unwrap()
    );
    assert!(
        fs::read(dir.join(second))
            .unwrap()
            .starts_with(&fs::read(v1.join(second)).unwrap())
    );
    assert!(concatenated(&dir).starts_with(&concatenated(&v1)));

    let sample = sample_dir().join("mixed");
    assert_eq!(file_names(&sample.join("record")), MIXED_FILES);
    for name in &names {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            fs::read(sample.join("record").join(name)).unwrap(),
            "{name} differs from the mixed sample"
        );
    }
    assert_eq!(
        fs::read_to_string(sample.join("last-fingerprint")).unwrap(),
        format!("{last}\n")
    );
}

/// The mixed sample verified by the crate: `verify_chain` on `tests/sample/mixed/record` returns
/// the fingerprint in `tests/sample/mixed/last-fingerprint`, and the lines keep their own `v`.
#[test]
fn mixed_sample_verified_by_the_crate() {
    let sample = sample_dir().join("mixed");
    let expected = fs::read_to_string(sample.join("last-fingerprint")).unwrap();
    let mut versions = Vec::new();
    let fp = read_chain(sample.join("record"), |line| {
        versions.push(line["v"].as_u64().unwrap());
    })
    .unwrap();
    assert_eq!(fp, expected.trim_end_matches('\n'));
    assert_eq!(versions, [[1; 7].as_slice(), &[2; 9]].concat());
}

/// The version 3 events that the version 3 sample appends to the mixed sample: a `proof` with no
/// state for the token and one with each state, a `discovery`, a `check` of a domain from
/// outside, and an `outcome` with each new state. The names and the addresses are reserved ones.
fn v3_sample_events() -> Vec<Event> {
    let base = |time: &str, kind: Kind, state: Option<State>, action: &str| Event {
        version: 3,
        installation: "inst-sample".into(),
        time: time.into(),
        corr: Some("corr-3".into()),
        kind,
        component: Some("gateway".into()),
        target: Some("range.test".into()),
        action: Some(action.into()),
        inputs: json!({}),
        outputs: json!({}),
        state,
    };
    let token = "ab".repeat(32);
    let mut add = base("2026-12-19T09:00:00Z", Kind::Proof, None, "domain_add");
    add.corr = None;
    add.inputs = json!({"method": "dns"});
    add.outputs = json!({
        "token": token,
        "label": "_seawall-proof.range.test",
        "value": format!("seawall-proof={token}"),
    });
    let proof = |time: &str, state: State, answer: &str| {
        let mut e = base(time, Kind::Proof, Some(state), "domain_prove");
        e.corr = None;
        e.inputs = json!({"method": "dns"});
        e.outputs = json!({
            "servers": [{"name": "ns1.range.test", "address": "192.0.2.53", "answer": answer}],
            "lapsed": false,
        });
        e
    };
    let mut discovery = base("2026-12-19T09:03:00Z", Kind::Discovery, None, "discover");
    discovery.target = Some("range.test/www.range.test".into());
    discovery.outputs = json!({
        "names": ["www.range.test"],
        "cname": null,
        "addresses": [{
            "address": "2001:db8::10",
            "class": "unconfirmed",
            "provider": null,
            "rdap_owner": null,
            "rdap_reason": null,
            "reverse": null,
        }],
        "sources": ["dns", "label"],
        "wildcard_certificate": false,
        "new": true,
        "gone": false,
    });
    let mut check = base(
        "2026-12-19T09:03:01Z",
        Kind::Check,
        Some(State::Finding),
        "outside_check",
    );
    check.outputs = json!({
        "check": "dmarc-weak",
        "phase": "passive",
        "observe": "dmarc_policy",
        "part": null,
        "scope_target": null,
        "egress": null,
        "reason": null,
        "results": [{
            "address": null,
            "port": null,
            "value": "none",
            "state": "finding",
            "reason": null,
            "evidence": {"record": "v=DMARC1; p=none"},
        }],
    });
    let outcome = |time: &str, corr: &str, state: State, done: u64, reason: Option<&str>| {
        let mut e = base(time, Kind::Outcome, Some(state), "run");
        e.corr = Some(corr.into());
        e.outputs = json!({
            "sessions": 2,
            "sessions_done": done,
            "reason": reason,
            "domains": ["range.test"],
        });
        e
    };
    vec![
        add,
        proof("2026-12-19T09:01:00Z", State::Proved, "token"),
        proof("2026-12-19T09:02:00Z", State::NotProved, "none"),
        discovery,
        check,
        outcome("2026-12-19T09:04:00Z", "corr-4", State::Completed, 2, None),
        outcome(
            "2026-12-19T09:05:00Z",
            "corr-5",
            State::Stopped,
            1,
            Some("stopped"),
        ),
    ]
}

/// The version 3 sample written by the crate: a writer opened on a copy of the mixed sample, with
/// the sample's size limit, appends the version 3 events. The files are exactly those of
/// `tests/sample/v3/record`, byte for byte, and the last fingerprint is in
/// `tests/sample/v3/last-fingerprint`.
///
/// The mixed sample is a byte prefix of the version 3 record, checked before anything else. The
/// version 3 sample is frozen: no run rewrites it, also not under `EVIDENCE_BLESS=1`.
#[test]
fn v3_sample_written_by_the_crate() {
    let mixed = sample_dir().join("mixed").join("record");
    let tmp = TempDir::new();
    let dir = tmp.record();
    fs::create_dir_all(&dir).unwrap();
    for name in MIXED_FILES {
        fs::copy(mixed.join(name), dir.join(name)).unwrap();
    }
    // The writer goes on from the last version 2 line: the next `seq`, and its fingerprint in
    // `prev`.
    let mixed_last = verify_chain(&mixed).unwrap();
    let mut w = Writer::open(&dir, SAMPLE_MAX_BYTES).unwrap();
    assert_eq!(w.seq(), 16);
    let mut last = String::new();
    for e in v3_sample_events() {
        last = w.append(&e).unwrap();
    }
    drop(w);
    assert!(concatenated(&dir).starts_with(&concatenated(&mixed)));
    let first = &read_all(&dir).unwrap()[16];
    assert_eq!(first["v"], 3);
    assert_eq!(first["seq"], 17);
    assert_eq!(first["prev"], mixed_last.as_str());

    let names = file_names(&dir);
    let sample = sample_dir().join("v3");
    assert_eq!(file_names(&sample.join("record")), names);
    for name in &names {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            fs::read(sample.join("record").join(name)).unwrap(),
            "{name} differs from the version 3 sample"
        );
    }
    assert_eq!(
        fs::read_to_string(sample.join("last-fingerprint")).unwrap(),
        format!("{last}\n")
    );
}

/// The version 3 sample verified by the crate: `verify_chain` on `tests/sample/v3/record` returns
/// the fingerprint in `tests/sample/v3/last-fingerprint`, and the lines keep their own `v`.
#[test]
fn v3_sample_verified_by_the_crate() {
    let sample = sample_dir().join("v3");
    let expected = fs::read_to_string(sample.join("last-fingerprint")).unwrap();
    let mut versions = Vec::new();
    let fp = read_chain(sample.join("record"), |line| {
        versions.push(line["v"].as_u64().unwrap());
    })
    .unwrap();
    assert_eq!(fp, expected.trim_end_matches('\n'));
    assert_eq!(versions, [[1; 7].as_slice(), &[2; 9], &[3; 7]].concat());
}

/// The size limit of the version 4 part of its sample. A `model_call` line has more than half of
/// [`SAMPLE_MAX_BYTES`], so the larger limit puts more than one version 4 line into a file.
const SAMPLE_V4_MAX_BYTES: u64 = 4096;

/// The version 4 events that the version 4 sample appends to the version 3 sample: a `model_call`
/// with each of its states, a `draft`, a `withdrawal` and an `evaluation`, and the `intent` of a
/// call and the `approval` of a draft. The digests and the user are made up. The `draft` has no
/// `model_call` yet: [`v4_sample_written_by_the_crate`] sets it to the fingerprint of the line
/// before it, the answered `model_call`.
fn v4_sample_events() -> Vec<Event> {
    let base = |time: &str, kind: Kind, state: Option<State>, action: &str, request: Value| Event {
        version: 4,
        installation: "inst-sample".into(),
        time: time.into(),
        corr: Some("corr-6".into()),
        kind,
        component: Some("gateway".into()),
        target: None,
        action: Some(action.into()),
        inputs: json!({
            "caller": {"role": "approver", "uid": 1001, "user": "alice"},
            "request": request,
        }),
        outputs: json!({}),
        state,
    };
    // Adds the fields of `fields` to the inputs, beside the caller and the request.
    let with_inputs = |mut e: Event, fields: Value| {
        let inputs = e.inputs.as_object_mut().unwrap();
        inputs.extend(fields.as_object().unwrap().clone());
        e
    };
    let draft_new = json!({
        "op": "draft_new",
        "id": "libde265-dsa",
        "map": {"libde265": ["libde265-0"]},
        "route": "local",
    });
    let prompt = json!({
        "task": "draft_check",
        "route": "local",
        "prompt_sha256": "1".repeat(64),
        "prompt_bytes": 5834,
        "template_sha256": "2".repeat(64),
        "input_sha256": "3".repeat(64),
        "config_sha256": "4".repeat(64),
    });
    let model = json!({
        "url": "http://127.0.0.1:8080/v1",
        "model": "gpt-oss-120b",
        "model_sha256": "5".repeat(64),
        "model_file": "matched",
    });
    let intent = with_inputs(
        base(
            "2026-12-20T09:00:00Z",
            Kind::Intent,
            None,
            "model_call",
            draft_new.clone(),
        ),
        prompt.clone(),
    );
    let call = |time: &str, corr: &str, state: State, outputs: Value| {
        let e = base(
            time,
            Kind::ModelCall,
            Some(state),
            "draft_new",
            draft_new.clone(),
        );
        let mut e = with_inputs(with_inputs(e, prompt.clone()), model.clone());
        e.corr = Some(corr.into());
        e.outputs = outputs;
        e
    };
    let answered = call(
        "2026-12-20T09:00:41Z",
        "corr-6",
        State::Answered,
        json!({
            "output_sha256": "6".repeat(64),
            "output_bytes": 912,
            "http_status": 200,
            "elapsed_ms": 41230,
            "input_tokens": 1611,
            "output_tokens": 240,
            "model_reported": "gpt-oss-120b",
            "cost_microusd": 0,
            "cost_source": "none",
            "month_spent_microusd": null,
            "reason": null,
        }),
    );
    // A call without an answer has no output, no tokens and no model name.
    let no_answer = |elapsed_ms: u64, reason: &str| {
        json!({
            "output_sha256": null,
            "output_bytes": null,
            "http_status": null,
            "elapsed_ms": elapsed_ms,
            "input_tokens": null,
            "output_tokens": null,
            "model_reported": null,
            "cost_microusd": 0,
            "cost_source": "none",
            "month_spent_microusd": null,
            "reason": reason,
        })
    };
    let mut draft = with_inputs(
        base(
            "2026-12-20T09:00:42Z",
            Kind::Draft,
            None,
            "draft_new",
            draft_new.clone(),
        ),
        json!({
            "id": "libde265-dsa",
            "origin": "model",
            "source": null,
            "model_call": null,
        }),
    );
    draft.outputs = json!({
        "digest": "8".repeat(64),
        "valid": true,
        "reason": null,
        "packages": [{
            "package": "libde265-0",
            "distribution": "debian 13",
            "fixed_version": "1.0.15-1+deb13u1",
        }],
        "marks": [{"package": "in_input", "fixed_version": "in_input"}],
    });
    let mut approval = with_inputs(
        base(
            "2026-12-20T09:10:00Z",
            Kind::Approval,
            None,
            "check_approve",
            json!({"op": "check_approve", "digest": "8".repeat(64)}),
        ),
        json!({"digest": "8".repeat(64)}),
    );
    approval.corr = None;
    approval.outputs = json!({"id": "libde265-dsa", "class": "human-only", "origin": "model"});
    let mut withdrawal = with_inputs(
        base(
            "2026-12-20T09:40:00Z",
            Kind::Withdrawal,
            None,
            "check_withdraw",
            json!({"op": "check_withdraw", "id": "libde265-dsa"}),
        ),
        json!({"id": "libde265-dsa"}),
    );
    withdrawal.corr = None;
    withdrawal.outputs = json!({"digest": "8".repeat(64)});
    let mut evaluation = with_inputs(
        base(
            "2026-12-20T10:00:00Z",
            Kind::Evaluation,
            None,
            "model_evaluate",
            json!({"op": "model_evaluate", "runs": 2, "route": "local"}),
        ),
        json!({
            "runs": 2,
            "route": "local",
            "eval_set_sha256": "9".repeat(64),
            "config_sha256": "4".repeat(64),
        }),
    );
    evaluation = with_inputs(evaluation, model.clone());
    evaluation.corr = Some("corr-9".into());
    evaluation.outputs = json!({
        "fixtures": {
            "curl": {"accepted": 0, "failed": 2, "wrong_in_input": 0},
            "libde265": {"accepted": 2, "failed": 0, "wrong_in_input": 0},
        },
        "meets_default_bar": false,
        "meets_option_bar": false,
    });
    vec![
        intent,
        answered,
        draft,
        approval,
        call(
            "2026-12-20T09:30:00Z",
            "corr-7",
            State::Failed,
            no_answer(600_000, "timeout"),
        ),
        call(
            "2026-12-20T09:35:00Z",
            "corr-8",
            State::Refused,
            no_answer(0, "busy"),
        ),
        withdrawal,
        evaluation,
    ]
}

/// The version 4 sample written by the crate: a writer opened on a copy of the version 3 sample,
/// with the limit `SAMPLE_V4_MAX_BYTES`, appends the version 4 events. The files are exactly those
/// of `tests/sample/v4/record`, byte for byte, and the last fingerprint is in
/// `tests/sample/v4/last-fingerprint`.
///
/// The version 3 sample is a byte prefix of the version 4 record, checked before anything else.
/// The version 4 sample is frozen: no run rewrites it, also not under `EVIDENCE_BLESS=1`.
#[test]
fn v4_sample_written_by_the_crate() {
    let v3 = sample_dir().join("v3").join("record");
    let tmp = TempDir::new();
    let dir = tmp.record();
    fs::create_dir_all(&dir).unwrap();
    for name in file_names(&v3) {
        fs::copy(v3.join(&name), dir.join(&name)).unwrap();
    }
    // The writer goes on from the last version 3 line: the next `seq`, and its fingerprint in
    // `prev`.
    let v3_last = verify_chain(&v3).unwrap();
    let mut w = Writer::open(&dir, SAMPLE_V4_MAX_BYTES).unwrap();
    assert_eq!(w.seq(), 23);
    let mut last = String::new();
    for mut e in v4_sample_events() {
        if e.kind == Kind::Draft {
            e.inputs["model_call"] = json!(last);
        }
        last = w.append(&e).unwrap();
    }
    drop(w);
    assert!(concatenated(&dir).starts_with(&concatenated(&v3)));
    let all = read_all(&dir).unwrap();
    let first = &all[23];
    assert_eq!(first["v"], 4);
    assert_eq!(first["seq"], 24);
    assert_eq!(first["prev"], v3_last.as_str());
    // The draft names the answered call, which is the line before it.
    let (answered, draft) = (&all[24], &all[25]);
    assert_eq!(answered["state"], "answered");
    assert_eq!(draft["kind"], "draft");
    assert_eq!(draft["inputs"]["model_call"], draft["prev"]);

    let names = file_names(&dir);
    // A file with two version 4 lines lets an edited line break the chain inside its file.
    let mut most = 0;
    for name in &names {
        let v4: Vec<String> = lines(&dir.join(name))
            .into_iter()
            .filter(|l| l.starts_with(r#"{"v":4,"#))
            .collect();
        assert!(v4.iter().all(|l| l.len() < 2048), "{name}");
        most = most.max(v4.len());
    }
    assert!(most >= 2, "no file holds two version 4 lines");

    let sample = sample_dir().join("v4");
    assert_eq!(file_names(&sample.join("record")), names);
    for name in &names {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            fs::read(sample.join("record").join(name)).unwrap(),
            "{name} differs from the version 4 sample"
        );
    }
    assert_eq!(
        fs::read_to_string(sample.join("last-fingerprint")).unwrap(),
        format!("{last}\n")
    );
}

/// The version 4 sample verified by the crate: `read_chain` on `tests/sample/v4/record` returns
/// the fingerprint in `tests/sample/v4/last-fingerprint`, and the lines keep their own `v`.
#[test]
fn v4_sample_verified_by_the_crate() {
    let sample = sample_dir().join("v4");
    let expected = fs::read_to_string(sample.join("last-fingerprint")).unwrap();
    let mut versions = Vec::new();
    let fp = read_chain(sample.join("record"), |line| {
        versions.push(line["v"].as_u64().unwrap());
    })
    .unwrap();
    assert_eq!(fp, expected.trim_end_matches('\n'));
    assert_eq!(
        versions,
        [[1; 7].as_slice(), &[2; 9], &[3; 7], &[4; 8]].concat()
    );
}

/// One changed character in a version 4 line of the version 4 sample breaks the chain at the next
/// line.
#[test]
fn edited_version_4_line_fails() {
    let v4 = sample_dir().join("v4").join("record");
    let tmp = TempDir::new();
    let dir = tmp.record();
    fs::create_dir_all(&dir).unwrap();
    for name in file_names(&v4) {
        fs::copy(v4.join(&name), dir.join(&name)).unwrap();
    }
    // The first version 4 line follows the three lines of the last file of the version 3 sample.
    let path = file(&dir, 7);
    let mut l = lines(&path);
    assert!(l[3].starts_with(r#"{"v":4,"#) && l.len() > 4);
    let edited = l[3].replace("2026-12-20T09:00:00Z", "2026-12-20T09:00:09Z");
    assert_ne!(edited, l[3]);
    l[3] = edited;
    fs::write(&path, l.concat()).unwrap();
    let err = verify_chain(&dir).unwrap_err();
    assert!(
        matches!(&err, Error::BrokenChain { line: 5, file, .. } if *file == path),
        "{err}"
    );
}

/// The size limit of the version 5 part of its sample, which puts both `decline` lines into the last
/// file of the version 4 sample.
const SAMPLE_V5_MAX_BYTES: u64 = 8192;

/// The version 5 events that the version 5 sample appends to the version 4 sample: a `decline` with a
/// reason and one without. The digests, the host key and the user are made up.
fn v5_sample_events() -> Vec<Event> {
    let decline = |time: &str, plan: &str, reason: Value, outputs: Value| Event {
        version: 5,
        installation: "inst-sample".into(),
        time: time.into(),
        corr: Some(plan.into()),
        kind: Kind::Decline,
        component: Some("gateway".into()),
        target: Some("web-1".into()),
        action: Some("fix_decline".into()),
        inputs: json!({
            "caller": {"role": "approver", "uid": 1001, "user": "alice"},
            "request": {
                "op": "fix_decline",
                "plan_id": plan,
                "reason": reason,
                "commands_sha256": outputs["commands_sha256"],
            },
        }),
        outputs,
        state: None,
    };
    // The finding, the step, its words, the guard delay and the end of the plan.
    let block = |plan: &str, [finding, step, args, guard, not_after]: [&str; 5]| {
        format!(
            "seawall-plan 2\ntarget web-1\nhost-key SHA256:{}\nplan {plan}\nfinding {finding}\n\
             step {step}\nargs {args}\nguard {guard}\nrecipe {}\nnot-after {not_after}\nnonce {}\n",
            "A".repeat(43),
            "e".repeat(64),
            "0".repeat(32),
        )
    };
    let ssh_block = [
        "ssh-password-login",
        "ssh_disable_password_login",
        "-",
        "300",
        "2026-12-27T08:55:00Z",
    ];
    let account_block = [
        "default-account-unlocked guest",
        "account_lock",
        "guest",
        "-",
        "2026-12-27T09:01:00Z",
    ];
    let ssh = "p00000000000000a1";
    let account = "p00000000000000a2";
    vec![
        decline(
            "2026-12-26T09:00:00Z",
            ssh,
            json!("We change this with our own tool"),
            json!({
                "plan_id": ssh,
                "check": "ssh-password-login",
                "argument": null,
                "step": "ssh_disable_password_login",
                "params": [],
                "reachability_affecting": true,
                "guard_delay": 300,
                "health": [{"health": "ssh_reconnect", "argument": null}],
                "expires": "2026-12-27T08:55:00Z",
                "block": block(ssh, ssh_block),
                "block_sha256": "a".repeat(64),
                "commands_sha256": "b".repeat(64),
            }),
        ),
        decline(
            "2026-12-26T09:05:00Z",
            account,
            Value::Null,
            json!({
                "plan_id": account,
                "check": "default-account-unlocked",
                "argument": "guest",
                "step": "account_lock",
                "params": ["guest"],
                "reachability_affecting": false,
                "guard_delay": null,
                "health": [{"health": "ssh_reconnect", "argument": null}],
                "expires": "2026-12-27T09:01:00Z",
                "block": block(account, account_block),
                "block_sha256": "c".repeat(64),
                "commands_sha256": "d".repeat(64),
            }),
        ),
    ]
}

/// The version 5 sample written by the crate: a writer opened on a copy of the version 4 sample,
/// with the limit `SAMPLE_V5_MAX_BYTES`, appends the version 5 events. The files are exactly those
/// of `tests/sample/v5/record`, byte for byte, and the last fingerprint is in
/// `tests/sample/v5/last-fingerprint`.
///
/// The version 4 sample is a byte prefix of the version 5 record, checked before anything else.
/// With the environment variable `EVIDENCE_BLESS=1`, the test writes the files into
/// `tests/sample/v5/record` and the last fingerprint into `tests/sample/v5/last-fingerprint`
/// instead of comparing them. So a bless rewrites only the version 5 part. Use it only after an
/// intended change of the line format.
///
/// `scripts/tests/test_verify_chain.sh` reads the same files with the other reader, whole and with a
/// changed line.
#[test]
fn v5_sample_written_by_the_crate() {
    let v4 = sample_dir().join("v4").join("record");
    let tmp = TempDir::new();
    let dir = tmp.record();
    fs::create_dir_all(&dir).unwrap();
    for name in file_names(&v4) {
        fs::copy(v4.join(&name), dir.join(&name)).unwrap();
    }
    let mut w = Writer::open(&dir, SAMPLE_V5_MAX_BYTES).unwrap();
    let mut last = String::new();
    for e in v5_sample_events() {
        last = w.append(&e).unwrap();
    }
    drop(w);
    assert!(concatenated(&dir).starts_with(&concatenated(&v4)));
    assert_eq!(verify_chain(&dir).unwrap(), last);

    let names = file_names(&dir);
    // Both lines stand in one file, so a changed first one breaks the chain inside it.
    assert_eq!(names, file_names(&v4));
    let sample = sample_dir().join("v5");
    if blessing() {
        let record = sample.join("record");
        let _ = fs::remove_dir_all(&record);
        fs::create_dir_all(&record).unwrap();
        for name in &names {
            fs::copy(dir.join(name), record.join(name)).unwrap();
        }
        fs::write(sample.join("last-fingerprint"), format!("{last}\n")).unwrap();
        return;
    }
    assert_eq!(file_names(&sample.join("record")), names);
    for name in &names {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            fs::read(sample.join("record").join(name)).unwrap(),
            "{name} differs from the version 5 sample"
        );
    }
    assert_eq!(
        fs::read_to_string(sample.join("last-fingerprint")).unwrap(),
        format!("{last}\n")
    );
}

/// A record of one version 1 line and then `bad`, written with `to_line` and the right `prev`.
/// Returns the reader's error, or `None` when the record verifies.
fn second_line_error(tmp: &TempDir, bad: &Event) -> Option<Error> {
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let mut first = event("host-a");
    first.version = 1;
    let prev = w.append(&first).unwrap();
    drop(w);
    let mut f = OpenOptions::new().append(true).open(file(&dir, 1)).unwrap();
    writeln!(f, "{}", bad.to_line(2, &prev)).unwrap();
    verify_chain(&dir).err()
}

fn reason_of(err: &Error) -> &str {
    match err {
        Error::Malformed { reason, .. } => reason,
        other => panic!("not a malformed line: {other}"),
    }
}

/// Each line is checked under its own version: a kind and an outcome state are refused in a line
/// of the version before the one that brings them, and pass in every version from that one on.
/// `v` 0 and 6 are refused. The writer refuses the same events and writes nothing.
#[test]
fn lines_are_checked_under_their_own_version() {
    let with = |version: u64, kind: Kind, state: Option<State>| {
        let mut e = event("host-b");
        e.version = version;
        e.kind = kind;
        e.state = state;
        e
    };
    // Refused by the reader, on line 2, and by the writer, which writes nothing, with one text.
    let refused = |version: u64, kind: Kind, state: Option<State>, text: &str| {
        let tmp = TempDir::new();
        let err = second_line_error(&tmp, &with(version, kind, state)).expect("the line passed");
        assert!(matches!(&err, Error::Malformed { line: 2, .. }), "{err}");
        assert_eq!(reason_of(&err), text);
        let tmp = TempDir::new();
        let dir = tmp.record();
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        let err = w.append(&with(version, kind, state)).unwrap_err();
        assert!(
            matches!(&err, Error::StateNotAllowed { version: v, .. } if *v == version),
            "{err}"
        );
        assert_eq!(err.to_string(), text);
        assert!(!file(&dir, 1).exists());
    };

    // The version that brings the kind or the state, the kind and the state.
    let mut cases = Vec::new();
    for kind in [Kind::Run, Kind::Read, Kind::Exception, Kind::DataImport] {
        cases.push((2, kind, None));
    }
    for state in [State::NotStarted, State::WatchPassed, State::WatchFailed] {
        cases.push((2, Kind::Outcome, Some(state)));
    }
    for state in [None, Some(State::Proved), Some(State::NotProved)] {
        cases.push((3, Kind::Proof, state));
    }
    cases.push((3, Kind::Discovery, None));
    for state in [State::Completed, State::Stopped] {
        cases.push((3, Kind::Outcome, Some(state)));
    }
    for state in [State::Answered, State::Failed, State::Refused] {
        cases.push((4, Kind::ModelCall, Some(state)));
    }
    for kind in [Kind::Draft, Kind::Withdrawal, Kind::Evaluation] {
        cases.push((4, kind, None));
    }
    cases.push((5, Kind::Decline, None));
    for (brought_by, kind, state) in cases {
        let before = brought_by - 1;
        let text = match (kind, state) {
            (Kind::Outcome, Some(state)) => format!(
                "kind outcome does not allow state {} in version {before}",
                state.name()
            ),
            _ => format!("kind {} does not exist in version {before}", kind.name()),
        };
        refused(before, kind, state, &text);
        for version in brought_by..=VERSION {
            let tmp = TempDir::new();
            let err = second_line_error(&tmp, &with(version, kind, state));
            assert!(err.is_none(), "{kind:?} {state:?} in version {version}");
        }
    }

    // A kind of an earlier version with a state that it does not take is still checked.
    for version in [2, 3, 4] {
        refused(
            version,
            Kind::Intent,
            Some(State::Applied),
            &format!("kind intent does not allow state applied in version {version}"),
        );
    }
    // The states of `proof` are its own, and `discovery` takes none.
    refused(
        3,
        Kind::Outcome,
        Some(State::Proved),
        "kind outcome does not allow state proved in version 3",
    );
    refused(
        3,
        Kind::Discovery,
        Some(State::Proved),
        "kind discovery does not allow state proved in version 3",
    );

    // The new states are those of `model_call` alone, which always has one of its three.
    for version in [3, 4] {
        refused(
            version,
            Kind::Outcome,
            Some(State::Answered),
            &format!("kind outcome does not allow state answered in version {version}"),
        );
    }
    refused(
        4,
        Kind::ModelCall,
        None,
        "kind model_call does not allow state null in version 4",
    );
    refused(
        4,
        Kind::ModelCall,
        Some(State::Applied),
        "kind model_call does not allow state applied in version 4",
    );
    refused(
        4,
        Kind::Draft,
        Some(State::Answered),
        "kind draft does not allow state answered in version 4",
    );

    for v in [0, 6] {
        refused(
            v,
            Kind::Check,
            Some(State::Clean),
            &format!("v is {v}, not from 1 to 5"),
        );
    }
}

/// Events of versions 1 to 4, written with the writer, come back with their own `v`. A line
/// of a lower version than the line before it is refused by the reader, also across files, and by
/// the writer, also after it opens the record again.
#[test]
fn event_version_round_trips() {
    let versioned = |target: &str, version: u64| {
        let mut e = event(target);
        e.version = version;
        e
    };
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let versions = [1, 1, 2, 2, 3, 3, 4, 4];
    for v in versions {
        w.append(&versioned("host-a", v)).unwrap();
    }
    let mut seen = Vec::new();
    let fp = read_chain(&dir, |line| seen.push(line["v"].as_u64().unwrap())).unwrap();
    assert_eq!(seen, versions);
    let all: Vec<u64> = read_all(&dir)
        .unwrap()
        .iter()
        .map(|l| l["v"].as_u64().unwrap())
        .collect();
    assert_eq!(all, versions);

    // The writer refuses a lower version and writes nothing, also after a reopen.
    for old in [1, 2, 3] {
        let err = w.append(&versioned("host-b", old)).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::VersionLowered { version, previous: 4 } if *version == old
            ),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            format!("v is {old}, lower than v 4 of the previous line")
        );
    }
    drop(w);
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    for old in [1, 2, 3] {
        assert!(matches!(
            w.append(&versioned("host-b", old)),
            Err(Error::VersionLowered { .. })
        ));
    }
    assert_eq!(verify_chain(&dir).unwrap(), fp);
    assert_eq!(read_all(&dir).unwrap().len(), 8);

    // The reader refuses a lower version after a higher one, in the same file and in the next
    // file.
    for (old, previous) in [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)] {
        for next_file in [false, true] {
            let tmp = TempDir::new();
            let dir = tmp.record();
            let mut w = Writer::open(&dir, 1 << 20).unwrap();
            let prev = w.append(&versioned("host-a", previous)).unwrap();
            drop(w);
            let (path, line) = if next_file {
                (file(&dir, 2), 1)
            } else {
                (file(&dir, 1), 2)
            };
            let mut f = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
                .unwrap();
            writeln!(f, "{}", versioned("host-b", old).to_line(2, &prev)).unwrap();
            drop(f);
            let err = verify_chain(&dir).unwrap_err();
            assert!(
                matches!(&err, Error::Malformed { line: l, file, .. } if *l == line && *file == path),
                "{err}"
            );
            assert_eq!(
                reason_of(&err),
                format!("v is {old}, lower than v {previous} of the previous line")
            );
        }
    }
}

/// `docs/evidence-schema.md` names every reason of `REASONS`.
#[test]
fn the_schema_names_every_reason() {
    let schema = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/evidence-schema.md");
    let page = fs::read_to_string(schema).unwrap();
    let start = page
        .find("## Reasons, version 2")
        .expect("docs/evidence-schema.md has no \"Reasons, version 2\" section");
    let section = &page[start..];
    let text = match section[1..].find("\n## ") {
        Some(end) => &section[..end + 1],
        None => section,
    };
    for reason in REASONS {
        assert!(
            text.contains(&format!("`{reason}`")),
            "\"Reasons, version 2\" of docs/evidence-schema.md does not name {reason}"
        );
    }
}

/// A snapshot holds the lines that the record had when it was taken, also after appends to its
/// last file and to a new one.
#[test]
fn a_snapshot_ends_at_its_last_line() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 2000).unwrap();
    let empty = Snapshot::take(&dir).unwrap();
    let mut taken = Vec::new();
    for n in 0..20 {
        let fp = w.append(&event(&format!("host-{n}"))).unwrap();
        taken.push((Snapshot::take(&dir).unwrap(), fp));
    }
    assert!(file(&dir, 2).exists());
    assert_eq!(empty.read_chain(|_| {}).unwrap(), ZERO_FINGERPRINT);
    let all = read_all(&dir).unwrap();
    for (i, (snapshot, fp)) in taken.iter().enumerate() {
        let mut seen = Vec::new();
        assert_eq!(snapshot.read_chain(|line| seen.push(line)).unwrap(), *fp);
        assert_eq!(seen, all[..=i]);
    }
    let missing = tmp.0.join("missing");
    assert!(matches!(Snapshot::take(&missing), Err(Error::Io(_))));
}

/// `read_chain` on a broken record gives the error of `verify_chain`.
#[test]
fn read_chain_fails_as_verify_chain_does() {
    let tmp = TempDir::new();
    let dir = three_lines(&tmp);
    let path = file(&dir, 1);
    let mut l = lines(&path);
    l[1] = l[1].replace("host-b", "host-x");
    fs::write(&path, l.concat()).unwrap();
    let expected = verify_chain(&dir).unwrap_err().to_string();
    let err = read_chain(&dir, |_| {}).unwrap_err();
    assert!(matches!(&err, Error::BrokenChain { line: 3, .. }), "{err}");
    assert_eq!(err.to_string(), expected);

    let missing = tmp.0.join("missing");
    assert!(matches!(read_chain(&missing, |_| {}), Err(Error::Io(_))));
}
