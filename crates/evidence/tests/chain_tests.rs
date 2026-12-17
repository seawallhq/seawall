//! Tests of the record: the line format, the chain, rotation, reopening and failed writes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::{
    Error, Event, Kind, State, Writer, ZERO_FINGERPRINT, fingerprint, read_all, verify_chain,
};
use serde_json::json;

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
        r#"{"v":1,"installation":"inst-1","seq":1,"time":"2026-12-17T10:00:00Z","corr":"c-1","#,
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
