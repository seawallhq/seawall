//! Tests of the record: the line format, the chain, rotation, reopening, failed writes and the
//! fixed sample in `tests/sample/`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::{
    Error, Event, Kind, State, Writer, ZERO_FINGERPRINT, fingerprint, read_all, read_chain,
    verify_chain,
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

/// The fixed sample under `tests/sample/`, which `scripts/verify_chain.py` also reads.
fn sample_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("sample")
}

/// The size limit of the sample: the fifth line no longer fits, so it goes into the second file.
const SAMPLE_MAX_BYTES: u64 = 1420;

/// The seven events of the sample: one of each kind, a `null` and a string `target`, a string
/// with a quote, a backslash, a line feed and non-ASCII characters, nested objects and arrays, an
/// integer and a float.
fn sample_events() -> Vec<Event> {
    let base = |time: &str, kind: Kind, state: Option<State>| Event {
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

/// Sample written by the crate: a writer with the sample's size limit writes exactly the files of
/// `tests/sample/record`, byte for byte.
///
/// With the environment variable `EVIDENCE_BLESS=1`, the test writes the files into
/// `tests/sample/record` and the last fingerprint into `tests/sample/last-fingerprint` instead of
/// comparing them. Use it only after an intended change of the line format.
#[test]
fn sample_written_by_the_crate() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, SAMPLE_MAX_BYTES).unwrap();
    let mut last = String::new();
    for e in sample_events() {
        last = w.append(&e).unwrap();
    }
    drop(w);
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["evidence-000001.jsonl", "evidence-000002.jsonl"]);

    let sample = sample_dir();
    if std::env::var("EVIDENCE_BLESS").as_deref() == Ok("1") {
        let record = sample.join("record");
        let _ = fs::remove_dir_all(&record);
        fs::create_dir_all(&record).unwrap();
        for name in &names {
            fs::copy(dir.join(name), record.join(name)).unwrap();
        }
        fs::write(sample.join("last-fingerprint"), format!("{last}\n")).unwrap();
        return;
    }
    for name in &names {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            fs::read(sample.join("record").join(name)).unwrap(),
            "{name} differs from the sample"
        );
    }
    assert_eq!(
        fs::read_to_string(sample.join("last-fingerprint")).unwrap(),
        format!("{last}\n")
    );
}

/// Sample verified by the crate: `verify_chain` on `tests/sample/record` returns the fingerprint
/// in `tests/sample/last-fingerprint`.
#[test]
fn sample_verified_by_the_crate() {
    // Under EVIDENCE_BLESS=1, the test above rewrites the sample on another thread.
    if std::env::var("EVIDENCE_BLESS").as_deref() == Ok("1") {
        return;
    }
    let sample = sample_dir();
    let expected = fs::read_to_string(sample.join("last-fingerprint")).unwrap();
    assert_eq!(
        verify_chain(sample.join("record")).unwrap(),
        expected.trim_end_matches('\n')
    );
}

/// `read_chain` on the fixed sample passes the lines of `read_all` to its function, in order,
/// and returns the fingerprint of `verify_chain`.
#[test]
fn read_chain_agrees_with_read_all_and_verify_chain_on_the_sample() {
    if std::env::var("EVIDENCE_BLESS").as_deref() == Ok("1") {
        return;
    }
    let record = sample_dir().join("record");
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
