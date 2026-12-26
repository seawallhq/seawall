//! Tests of the follower: files checked side by side against `verify_chain`, and a part that is read
//! again against `read_all`. The tests of a record that changes while a program follows it are in
//! `crates/web/tests/source_tests.rs`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::{
    Event, Follower, Kind, State, VERSION, ZERO_FINGERPRINT, fingerprint, read_all, verify_chain,
};
use serde_json::{Value, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A folder of its own under the system temporary folder, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("evidence-follow-tests-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    /// The record directory inside the folder, with these files.
    fn record(&self, files: &[Vec<String>]) -> PathBuf {
        let dir = self.0.join("record");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (i, lines) in files.iter().enumerate() {
            fs::write(file(&dir, i + 1), lines.concat()).unwrap();
        }
        dir
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn file(dir: &Path, n: usize) -> PathBuf {
    dir.join(format!("evidence-{n:06}.jsonl"))
}

/// The line of event `n` after a line with this fingerprint, with its line feed.
fn line(version: u64, n: u64, prev: &str) -> String {
    let event = Event {
        version,
        installation: "inst-1".into(),
        time: "2026-12-17T10:00:00Z".into(),
        corr: None,
        kind: Kind::Check,
        component: Some("gateway".into()),
        target: Some("host-a".into()),
        action: Some("check".into()),
        inputs: json!({}),
        outputs: json!({ "n": n }),
        state: Some(State::Clean),
    };
    event.to_line(n, prev) + "\n"
}

/// A whole chain of files with these numbers of lines. `version` gives the version of each line.
fn chain(counts: &[u64], version: impl Fn(u64) -> u64) -> Vec<Vec<String>> {
    let mut seq = 0;
    let mut prev = ZERO_FINGERPRINT.to_string();
    let mut next = || {
        seq += 1;
        let line = line(version(seq), seq, &prev);
        prev = fingerprint(line.trim_end());
        line
    };
    counts
        .iter()
        .map(|count| (0..*count).map(|_| next()).collect())
        .collect()
}

/// Checks the record with the follower, this many files at a time and from the last file back when
/// `back` is true, and gives the last fingerprint and the `seq` of each line.
fn side_by_side(
    dir: &Path,
    step: usize,
    back: bool,
) -> Result<(String, Vec<u64>), evidence::Error> {
    let mut follower = Follower::open(dir)?;
    let count = follower.files();
    let mut starts: Vec<usize> = (0..count).step_by(step).collect();
    if back {
        starts.reverse();
    }
    let mut seqs = Vec::new();
    for start in starts {
        let range = start..(start + step).min(count);
        let read = follower.check(range, |line| line["seq"].as_u64())?;
        if back {
            seqs.splice(0..0, read);
        } else {
            seqs.extend(read);
        }
    }
    let tip = follower.tip();
    Ok((
        tip.map_or(ZERO_FINGERPRINT.to_string(), |tip| tip.fingerprint),
        seqs,
    ))
}

/// The fault that only this test finds: the join of the files lets through what the read of the
/// whole chain refuses.
#[test]
fn files_side_by_side_give_the_answer_of_verify_chain() {
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sample");
    let tmp = TempDir::new();
    let mut whole: Vec<PathBuf> = ["v1", "mixed", "v3", "v4", "v5"]
        .iter()
        .map(|name| samples.join(name).join("record"))
        .collect();
    let mut last_is_empty = chain(&[3, 2], |_| VERSION);
    last_is_empty.push(Vec::new());
    whole.push(tmp.record(&last_is_empty));
    for dir in whole {
        let lines = read_all(&dir).unwrap();
        let seqs: Vec<u64> = lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
        let expected = (verify_chain(&dir).unwrap(), seqs);
        for (step, back) in [(1, false), (1, true), (2, true), (9, false)] {
            assert_eq!(side_by_side(&dir, step, back).unwrap(), expected, "{dir:?}");
        }
    }

    type Break = fn(&mut Vec<Vec<String>>);
    let broken: [(&str, Break); 9] = [
        ("an edited line", |f| {
            f[1][0] = f[1][0].replace("host-a", "host-b");
        }),
        ("an edited last line of a file", |f| {
            f[0][2] = f[0][2].replace("host-a", "host-b");
        }),
        ("a removed line", |f| {
            f[1].remove(1);
        }),
        ("a removed first line of a file", |f| {
            f[1].remove(0);
        }),
        ("swapped lines", |f| f[2].swap(0, 1)),
        ("a file of another chain", |f| {
            f[1] = chain(&[3, 3, 3], |seq| if seq < 3 { 3 } else { 4 }).remove(1);
        }),
        ("a lower version at the start of a file", |f| {
            *f = chain(&[3, 3, 3], |seq| if seq < 4 { 4 } else { 3 });
        }),
        ("an empty file before the last", |f| f[1].clear()),
        (
            "a cut line before the last file, and an edit after it",
            |f| {
                let cut = f[1][2].trim_end().to_string();
                f[1][2] = cut;
                f[2][1] = f[2][1].replace("host-a", "host-b");
            },
        ),
    ];
    for (name, change) in broken {
        let mut files = chain(&[3, 3, 3], |_| VERSION);
        change(&mut files);
        let dir = tmp.record(&files);
        let expected = verify_chain(&dir).unwrap_err().to_string();
        for step in [1, 3] {
            let error = side_by_side(&dir, step, false).unwrap_err().to_string();
            assert_eq!(error, expected, "{name}");
        }
        assert!(side_by_side(&dir, 1, true).is_err(), "{name}, from the end");
    }
    let dir = tmp.record(&chain(&[3, 3, 3], |_| VERSION));
    fs::remove_file(file(&dir, 2)).unwrap();
    let expected = verify_chain(&dir).unwrap_err().to_string();
    assert_eq!(Follower::open(&dir).unwrap_err().to_string(), expected);
    fs::create_dir(file(&dir, 2)).unwrap();
    let error = Follower::open(&dir).unwrap_err().to_string();
    assert!(error.ends_with("not a regular file"), "{error}");
}

/// The fault that only this test finds: a line is shown again as checked and is another line.
#[test]
fn a_part_read_again_is_what_was_checked() {
    let tmp = TempDir::new();
    let files = chain(&[600, 1, 300], |_| VERSION);
    let dir = tmp.record(&files);
    let mut follower = Follower::open(&dir).unwrap();
    follower.check(0..3, |_| None::<()>).unwrap();
    let all = read_all(&dir).unwrap();
    // Around each mark (lines 1, 257 and 513 of the first file) and each end of a file.
    let edges = [
        0, 1, 2, 256, 257, 258, 512, 513, 600, 601, 602, 857, 858, 901, 902,
    ];
    let within = |from: u64, to: u64| -> Vec<Value> {
        let wanted = |l: &&Value| (from..=to).contains(&l["seq"].as_u64().unwrap());
        all.iter().filter(wanted).cloned().collect()
    };
    for from in edges {
        for to in edges {
            assert_eq!(
                follower.part(from, to).unwrap(),
                within(from, to),
                "{from} {to}"
            );
        }
        let known = match from {
            0 => Some(ZERO_FINGERPRINT.to_string()),
            902 => None,
            seq => files
                .concat()
                .get(seq as usize - 1)
                .map(|l| fingerprint(l.trim_end())),
        };
        assert_eq!(follower.fingerprint_at(from).unwrap(), known, "{from}");
    }

    // Lines 300 to 600 written again as a chain that fits in itself.
    let mut other = files[0].clone();
    let mut prev = fingerprint(other[298].trim_end());
    for (i, l) in other.iter_mut().enumerate().skip(299) {
        *l = line(VERSION, i as u64 + 1, &prev).replace("host-a", "host-b");
        prev = fingerprint(l.trim_end());
    }
    fs::write(file(&dir, 1), other.concat()).unwrap();
    assert_eq!(follower.part(1, 256).unwrap(), within(1, 256));
    assert_eq!(follower.part(601, 901).unwrap(), within(601, 901));
    for (from, to) in [(257, 257), (300, 300), (400, 700), (600, 600)] {
        assert!(follower.part(from, to).is_err(), "{from} {to}");
    }
}
