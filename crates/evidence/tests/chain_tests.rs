//! Tests of the record: the line format, the chain, rotation, reopening, failed writes, the
//! version of each line, and the fixed samples in `tests/sample/v1/` and `tests/sample/mixed/`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::{
    Error, Event, Kind, REASONS, State, VERSION, Writer, ZERO_FINGERPRINT, fingerprint, read_all,
    read_chain, verify_chain,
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
        r#"{"v":2,"installation":"inst-1","seq":1,"time":"2026-12-17T10:00:00Z","corr":"c-1","#,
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

/// The mixed sample written by the crate: the version 2 writer opened on a copy of the version 1
/// sample, with the sample's size limit, appends the version 2 events of the mixed sample. The
/// files are exactly those of `tests/sample/mixed/record`, byte for byte, and the last fingerprint
/// is in `tests/sample/mixed/last-fingerprint`.
///
/// The version 1 sample is a byte prefix of the mixed record, checked before anything else. With
/// the environment variable `EVIDENCE_BLESS=1`, the test writes the files into
/// `tests/sample/mixed/record` and the last fingerprint into `tests/sample/mixed/last-fingerprint`
/// instead of comparing them. So a bless rewrites only the version 2 part. Use it only after an
/// intended change of the line format.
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
    // Under EVIDENCE_BLESS=1, the test above rewrites the mixed sample on another thread.
    if blessing() {
        return;
    }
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

/// Each line is checked under its own version: a kind of version 2 and an outcome state of
/// version 2 are refused in a version 1 line and pass in a version 2 line, and `v` 0 and 3 are
/// refused. The writer refuses the same events and writes nothing.
#[test]
fn lines_are_checked_under_their_own_version() {
    let with = |version: u64, kind: Kind, state: Option<State>| {
        let mut e = event("host-b");
        e.version = version;
        e.kind = kind;
        e.state = state;
        e
    };
    let mut cases = Vec::new();
    for kind in [Kind::Run, Kind::Read, Kind::Exception, Kind::DataImport] {
        cases.push((
            kind,
            None,
            format!("kind {} does not exist in version 1", kind.name()),
        ));
    }
    for state in [State::NotStarted, State::WatchPassed, State::WatchFailed] {
        cases.push((
            Kind::Outcome,
            Some(state),
            format!(
                "kind outcome does not allow state {} in version 1",
                state.name()
            ),
        ));
    }
    for (kind, state, text) in cases {
        // Refused by the reader in a version 1 line, on line 2.
        let tmp = TempDir::new();
        let err = second_line_error(&tmp, &with(1, kind, state)).expect("a version 1 line passed");
        assert!(matches!(&err, Error::Malformed { line: 2, .. }), "{err}");
        assert_eq!(reason_of(&err), text);
        // Accepted in a version 2 line.
        let tmp = TempDir::new();
        assert!(second_line_error(&tmp, &with(2, kind, state)).is_none());
        // Refused by the writer, which writes nothing.
        let tmp = TempDir::new();
        let dir = tmp.record();
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        let err = w.append(&with(1, kind, state)).unwrap_err();
        assert!(
            matches!(&err, Error::StateNotAllowed { version: 1, .. }),
            "{err}"
        );
        assert_eq!(err.to_string(), text);
        assert!(!file(&dir, 1).exists());
    }
    // A version 1 kind with a state of version 1 is still checked in version 2.
    let tmp = TempDir::new();
    let err = second_line_error(&tmp, &with(2, Kind::Intent, Some(State::Applied))).unwrap();
    assert_eq!(
        reason_of(&err),
        "kind intent does not allow state applied in version 2"
    );

    for v in [0, 3] {
        let text = format!("v is {v}, not from 1 to 2");
        let tmp = TempDir::new();
        let err = second_line_error(&tmp, &with(v, Kind::Check, Some(State::Clean))).unwrap();
        assert!(matches!(&err, Error::Malformed { line: 2, .. }), "{err}");
        assert_eq!(reason_of(&err), text);
        let tmp = TempDir::new();
        let dir = tmp.record();
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        let err = w
            .append(&with(v, Kind::Check, Some(State::Clean)))
            .unwrap_err();
        assert!(matches!(&err, Error::StateNotAllowed { .. }), "{err}");
        assert_eq!(err.to_string(), text);
        assert!(!file(&dir, 1).exists());
    }
}

/// Events of version 1 and then version 2, written with the writer, come back with their own `v`.
/// A version 1 line after a version 2 line is refused by the reader, also across files, and by
/// the writer, also after it opens the record again.
#[test]
fn event_version_round_trips() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    let versions = [1, 1, 2, 2];
    for v in versions {
        let mut e = event("host-a");
        e.version = v;
        w.append(&e).unwrap();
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
    let mut old = event("host-b");
    old.version = 1;
    let text = "v is 1, lower than v 2 of the previous line";
    let err = w.append(&old).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::VersionLowered {
                version: 1,
                previous: 2
            }
        ),
        "{err}"
    );
    assert_eq!(err.to_string(), text);
    drop(w);
    let mut w = Writer::open(&dir, 1 << 20).unwrap();
    assert!(matches!(w.append(&old), Err(Error::VersionLowered { .. })));
    assert_eq!(verify_chain(&dir).unwrap(), fp);
    assert_eq!(read_all(&dir).unwrap().len(), 4);

    // The reader refuses a version 1 line after a version 2 line, in the same file and in the
    // next file.
    for next_file in [false, true] {
        let tmp = TempDir::new();
        let dir = tmp.record();
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        let prev = w.append(&event("host-a")).unwrap();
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
        writeln!(f, "{}", old.to_line(2, &prev)).unwrap();
        drop(f);
        let err = verify_chain(&dir).unwrap_err();
        assert!(
            matches!(&err, Error::Malformed { line: l, file, .. } if *l == line && *file == path),
            "{err}"
        );
        assert_eq!(reason_of(&err), text);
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
