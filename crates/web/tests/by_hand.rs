//! Two checks that a person runs by hand, because one needs a quiet machine and the other a record of
//! the test range. The README of the crate gives the commands.

use crate::support;

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use checks::Library;
use evidence::{Event, Kind, State, ZERO_FINGERPRINT, fingerprint, read_chain};
use gateway::report::Scanner;
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};
use support::{event, identity, run};
use web::{Source, Trouble};

const SERVERS: usize = 200;
/// The checks and the reads of one server in a run of its default profile.
const CHECKS: usize = 222;
const READS: usize = 259;
const RECORD_BYTES: u64 = 1_000_000_000;
/// The size at which the gateway starts a new file.
const FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The folder that this environment variable names.
fn folder(variable: &str) -> PathBuf {
    let folder = env::var_os(variable).unwrap_or_else(|| panic!("set {variable} to a folder"));
    PathBuf::from(folder)
}

/// Writes a record without a sync for each line.
struct Quick {
    dir: PathBuf,
    file: BufWriter<File>,
    files: usize,
    in_file: u64,
    total: u64,
    seq: u64,
    prev: String,
}

impl Quick {
    fn new(dir: &Path) -> Quick {
        Quick {
            file: BufWriter::new(File::create_new(dir.join("evidence-000001.jsonl")).unwrap()),
            dir: dir.to_path_buf(),
            files: 1,
            in_file: 0,
            total: 0,
            seq: 0,
            prev: ZERO_FINGERPRINT.to_string(),
        }
    }

    fn append(&mut self, event: &Event) {
        self.seq += 1;
        let line = event.to_line(self.seq, &self.prev);
        self.prev = fingerprint(&line);
        let len = line.len() as u64 + 1;
        if self.in_file + len > FILE_BYTES {
            self.files += 1;
            let path = self.dir.join(format!("evidence-{:06}.jsonl", self.files));
            self.file = BufWriter::new(File::create_new(path).unwrap());
            self.in_file = 0;
        }
        writeln!(self.file, "{line}").unwrap();
        self.in_file += len;
        self.total += len;
    }
}

/// What this command prints, on one line.
fn printed(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The time to check a record of 1 GB with the lines of one check a day of 200 servers.
///
/// It prints the load of the machine before and after, because the time of a busy machine says
/// little.
#[test]
#[ignore = "writes 1 GB; run it by hand on a quiet machine"]
fn one_gigabyte() {
    let dir = folder("SEAWALL_WEB_RECORD_OF_1_GB");
    assert!(
        fs::read_dir(&dir).unwrap().next().is_none(),
        "the folder is not empty"
    );
    let names: Vec<String> = (0..SERVERS).map(|n| format!("server-{n:03}")).collect();
    let on: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut record = Quick::new(&dir);
    let start = parse_utc("2026-11-01T12:00:00Z").unwrap();
    let mut day = 0;
    while record.total < RECORD_BYTES {
        let (month, date) = if day < 30 {
            (11, day + 1)
        } else {
            (12, day - 29)
        };
        let time = format!("2026-{month:02}-{date:02}T12:00:00Z");
        let corr = format!("r{day:016}");
        record.append(&run(&time, "check", &corr, "started", "strict", &on));
        for name in &on {
            for n in 0..READS {
                let outputs = json!({
                    "argument": format!("/etc/example/file-{n:03}.conf"),
                    "fact": "file_state",
                    "reason": null,
                    "value": "regular root root 0644 ".repeat(9),
                });
                record.append(&event(
                    &time,
                    Kind::Read,
                    "check",
                    &corr,
                    Some(name),
                    outputs,
                    None,
                ));
            }
            for n in 0..CHECKS {
                let finding = (n + day) % 40 == 0;
                let items = if finding {
                    json!([{ "key": "example", "fields": ["example", "0644"] }])
                } else {
                    json!([])
                };
                let outputs = json!({
                    "check": format!("example-check-{n:03}"),
                    "class": "reversible",
                    "items": items,
                    "os_release": "debian 13",
                    "profile": "strict",
                    "reads": [n],
                    "reason": null,
                    "results": [{ "argument": null, "fact": "file_state", "value": "regular root root 0644 ".repeat(7) }],
                });
                let state = if finding {
                    State::Finding
                } else {
                    State::Clean
                };
                let kind = Kind::Check;
                record.append(&event(
                    &time,
                    kind,
                    "check",
                    &corr,
                    Some(name),
                    outputs,
                    Some(state),
                ));
            }
        }
        record.append(&run(&time, "check", &corr, "complete", "strict", &on));
        day += 1;
    }
    record.file.flush().unwrap();
    let (lines, bytes, files) = (record.seq, record.total, record.files);
    drop(record);

    let cores = thread::available_parallelism().unwrap();
    println!("{lines} lines, {bytes} bytes, {files} files, {day} days, {cores} cores");
    println!("before: {}", printed("uptime", &[]));
    let now = start + (day as u64 - 1) * 86_400 + 3_600;
    let (done, peak) = (AtomicBool::new(false), AtomicU64::new(0));
    let (first, whole) = thread::scope(|scope| {
        scope.spawn(|| {
            let pid = std::process::id().to_string();
            while !done.load(Ordering::SeqCst) {
                let kib = printed("ps", &["-o", "rss=", "-p", &pid])
                    .parse()
                    .unwrap_or(0);
                peak.fetch_max(kib, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(100));
            }
        });
        let begin = Instant::now();
        let mut source = Source::open(&dir);
        while source.view().is_err() {
            source.advance(now);
            assert!(matches!(source.view(), Ok(_) | Err(Trouble::Reading)));
        }
        let first = begin.elapsed();
        while !source.view().unwrap().whole {
            source.advance(now);
        }
        let whole = begin.elapsed();
        done.store(true, Ordering::SeqCst);
        (first, whole)
    });
    println!("after: {}", printed("uptime", &[]));
    println!("first state after {first:.2?}, whole record after {whole:.2?}");
    println!("peak memory {} MiB", peak.load(Ordering::SeqCst) / 1024);
}

/// For the record of a test range, the fold gives the states of the operation `report`. It prints
/// the answer, to compare it with `seawall report --json` of a gateway on the same record.
#[test]
#[ignore = "needs a record of the test range; run it by hand"]
fn the_range_record() {
    let dir = folder("SEAWALL_WEB_RANGE_RECORD");
    let mut scanner = Scanner::default();
    let mut servers: BTreeMap<String, (String, Value)> = BTreeMap::new();
    read_chain(&dir, |line| {
        let outputs = &line["outputs"];
        if line["kind"] == "run" && line["action"] == "check" && outputs["phase"] == "started" {
            for (name, host) in outputs["hosts"].as_object().unwrap() {
                let profile = outputs["profiles"][name].as_str().unwrap().to_string();
                servers.insert(name.clone(), (profile, host.clone()));
            }
        }
        scanner.line(&line);
    })
    .unwrap();
    assert!(!servers.is_empty());
    let mut source = Source::open(&dir);
    while source.advance(0) {}
    let library = Library::built_in().unwrap();
    let wanted = || {
        let each = servers.iter();
        each.map(|(name, (profile, host))| (name.as_str(), profile.as_str(), host.clone()))
    };
    let answer = source.view().unwrap().fold.report(wanted(), &library);
    assert_eq!(answer, scanner.finish(wanted(), &library));
    for target in &answer.0 {
        assert!(target["corr"].is_string(), "no complete run: {target}");
    }
    // A machine that the record does not know has no state.
    let name = servers.keys().next().unwrap();
    let other = [(name.as_str(), "strict", identity("elsewhere"))];
    let (targets, accepted) = source.view().unwrap().fold.report(other, &library);
    assert!(targets[0]["corr"].is_null() && !accepted);
    println!(
        "{}",
        json!({ "targets": answer.0, "exit": u8::from(!answer.1) })
    );
}
