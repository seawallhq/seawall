//! `seawall-library record-sample`: a synthetic record of a chosen size, to measure `seawall status`.
//!
//! The record is a row of complete runs of `check` with the profile `strict`, one a day. The checks
//! and their reads come from the built-in library, and the lines have the fields that the gateway
//! writes for them. Every value is made up. The lines are made with `evidence::Event`, but not with
//! `evidence::Writer`, which syncs each line and needs over an hour for 1 GiB.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use checks::{Check, Class, Fact, Library, ReadKey};
use evidence::{Event, Kind, State, VERSION, ZERO_FINGERPRINT, fingerprint};
use protocol::plan_block::format_utc;
use serde_json::{Map, Value, json};

/// The size at which a new file starts: `RECORD_FILE_BYTES` of crates/gateway/src/main.rs.
const RECORD_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// The largest value that a line holds whole: `WHOLE_VALUE_BYTES` of crates/gateway/src/check_flow.rs.
const LONG_VALUE_BYTES: usize = 16 * 1024;
/// The value of every other read. All have one length.
const SHORT_VALUE: &str = "synthetic value of 32 characters";
/// The reads with a long value. On a server, the length of their values does not depend on the
/// number of accounts.
const LONG_READS: [(&str, &str); 4] = [
    ("active_units", ""),
    ("listening_ports", ""),
    ("glob_meta", "bin_dirs"),
    ("glob_meta", "lib_dirs"),
];

const INSTALLATION: &str = "synthetic-sample";
const PROFILE: &str = "strict";
const DISTRIBUTION: &str = "debian 13";
const TARGETS: usize = 20;
/// One check in this many is a finding.
const CHECKS_PER_FINDING: usize = 40;
/// The time of the first run, 2026-01-01T00:00:00Z.
const FIRST_RUN: u64 = 1_767_225_600;
const DAY: u64 = 86_400;

/// The arguments of the command.
pub struct Options<'a> {
    pub bytes: &'a str,
    pub out: &'a str,
}

/// Writes the record to a new folder, and gives the line that describes it. An error leaves no
/// folder.
pub fn run(options: &Options) -> Result<String, String> {
    let bytes = Some(options.bytes)
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .filter(|bytes| *bytes > 0)
        .ok_or("--bytes is not a whole number from 1 on")?;
    let written = generate(bytes, Path::new(options.out), RECORD_FILE_BYTES)?;
    Ok(format!(
        "synthetic record: {} bytes, {} lines, {} files, {} runs, last fingerprint {}\n",
        written.bytes, written.lines, written.files, written.runs, written.fingerprint
    ))
}

/// What a finished record holds.
struct Written {
    bytes: u64,
    lines: u64,
    files: u64,
    runs: u64,
    fingerprint: String,
}

/// Writes whole runs until the record has at least `bytes` bytes. No file passes `file_bytes`.
fn generate(bytes: u64, out: &Path, file_bytes: u64) -> Result<Written, String> {
    let library = Library::built_in().map_err(|e| format!("the built-in library: {e}"))?;
    let sample = Sample::new(&library)?;
    crate::fill_new_folder(out, "the record", || {
        let mut record = Record::new(out, file_bytes)?;
        let mut runs = 0;
        while record.bytes < bytes {
            sample.write_run(&mut record, runs)?;
            runs += 1;
        }
        record.close()?;
        Ok::<_, String>(Written {
            bytes: record.bytes,
            lines: record.lines,
            files: record.files,
            runs,
            fingerprint: record.last,
        })
    })
}

/// The files of a record that is being written. Nothing is synced.
struct Record<'a> {
    folder: &'a Path,
    file_bytes: u64,
    file: BufWriter<File>,
    /// The size of the last file.
    in_file: u64,
    files: u64,
    bytes: u64,
    lines: u64,
    /// The fingerprint of the last line.
    last: String,
}

impl Record<'_> {
    fn new(folder: &Path, file_bytes: u64) -> Result<Record<'_>, String> {
        Ok(Record {
            folder,
            file_bytes,
            file: create(folder, 1)?,
            in_file: 0,
            files: 1,
            bytes: 0,
            lines: 0,
            last: ZERO_FINGERPRINT.to_string(),
        })
    }

    /// Adds the line of this event and returns its `seq`.
    fn append(&mut self, event: &Event) -> Result<u64, String> {
        let too_large = || "the record is too large".to_string();
        let seq = self.lines.checked_add(1).ok_or_else(too_large)?;
        let line = event.to_line(seq, &self.last);
        let len = line.len() as u64 + 1;
        let bytes = self.bytes.checked_add(len).ok_or_else(too_large)?;
        // Every line is in one file, so this sum is at most `bytes`.
        if self.in_file > 0 && self.in_file + len > self.file_bytes {
            self.close()?;
            self.files += 1;
            self.file = create(self.folder, self.files)?;
            self.in_file = 0;
        }
        writeln!(self.file, "{line}").map_err(|e| e.to_string())?;
        self.in_file += len;
        self.bytes = bytes;
        self.lines = seq;
        self.last = fingerprint(&line);
        Ok(seq)
    }

    /// Writes what the buffer still holds. A dropped `BufWriter` would hide a failed write.
    fn close(&mut self) -> Result<(), String> {
        self.file.flush().map_err(|e| e.to_string())
    }
}

fn create(folder: &Path, number: u64) -> Result<BufWriter<File>, String> {
    let path: PathBuf = folder.join(format!("evidence-{number:06}.jsonl"));
    File::create_new(path)
        .map(BufWriter::new)
        .map_err(|e| e.to_string())
}

/// What every run of the sample repeats.
struct Sample<'a> {
    checks: Vec<&'a Check>,
    /// The reads of one target: `os_release`, then each read of the profile once. As in the gateway,
    /// these are the reads of all releases, because a batch starts before the release is known.
    reads: Vec<ReadKey>,
    targets: Vec<String>,
    without_rule: usize,
}

impl<'a> Sample<'a> {
    /// The checks and the reads of the profile. An error when the library no longer fits the sample.
    fn new(library: &'a Library) -> Result<Sample<'a>, String> {
        let profile = library.profile(PROFILE).unwrap_or_default();
        let ids: BTreeSet<&str> = profile.iter().map(|check| check.id()).collect();
        for check in &profile {
            // The gateway also writes a line for such a check, and the sample has none.
            if let Some(id) = check
                .requires()
                .iter()
                .find(|id| !ids.contains(id.as_str()))
            {
                return Err(format!(
                    "the check {} requires {id}, which is outside the profile {PROFILE}",
                    check.id()
                ));
            }
        }
        let mut reads = vec![ReadKey {
            fact: Fact::OsRelease,
            words: Vec::new(),
        }];
        for key in profile.iter().flat_map(|check| check.needed_reads()) {
            if !reads.contains(&key) {
                reads.push(key);
            }
        }
        for (fact, argument) in LONG_READS {
            if !reads.iter().any(|key| is_read(key, fact, argument)) {
                return Err(format!(
                    "the profile {PROFILE} no longer reads {}",
                    format!("{fact} {argument}").trim_end()
                ));
            }
        }
        Ok(Sample {
            checks: profile
                .into_iter()
                .filter(|check| check.runs_on(DISTRIBUTION))
                .collect(),
            reads,
            targets: (1..=TARGETS).map(|n| format!("sample-{n:02}")).collect(),
            without_rule: library.without_rule(DISTRIBUTION),
        })
    }

    /// Writes the lines of the run with this number, from 0.
    fn write_run(&self, record: &mut Record, number: u64) -> Result<(), String> {
        let time = number
            .checked_mul(DAY)
            .and_then(|seconds| seconds.checked_add(FIRST_RUN))
            .and_then(|seconds| format_utc(seconds).ok())
            .ok_or("the runs go past the year 9999")?;
        let event = |kind, target: Option<&str>, outputs, state| Event {
            version: VERSION,
            installation: INSTALLATION.to_string(),
            time: time.clone(),
            corr: Some(format!("r{number:016x}")),
            kind,
            component: Some("gateway".to_string()),
            target: target.map(str::to_string),
            action: Some("check".to_string()),
            inputs: json!({
                "caller": { "uid": 1000, "user": "synthetic", "role": "operator" },
                "request": { "op": "check", "profile": PROFILE },
            }),
            outputs,
            state,
        };
        record.append(&event(Kind::Run, None, self.run_outputs("started"), None))?;
        for target in &self.targets {
            let mut seqs = Vec::with_capacity(self.reads.len());
            for key in &self.reads {
                let mut outputs = read_of(key);
                outputs["status"] = json!("complete");
                seqs.push(record.append(&event(Kind::Read, Some(target), outputs, None))?);
            }
            for (index, check) in self.checks.iter().enumerate() {
                let finding = index % CHECKS_PER_FINDING == 0;
                let outputs = self.check_outputs(check, finding, &seqs);
                let state = if finding {
                    State::Finding
                } else {
                    State::Clean
                };
                record.append(&event(Kind::Check, Some(target), outputs, Some(state)))?;
            }
        }
        record.append(&event(Kind::Run, None, self.run_outputs("complete"), None))?;
        Ok(())
    }

    /// The `outputs` of the first and the last line of a run.
    fn run_outputs(&self, phase: &str) -> Value {
        let by_target = |value: &dyn Fn(&str) -> Value| -> Map<String, Value> {
            let targets = self.targets.iter();
            targets.map(|name| (name.clone(), value(name))).collect()
        };
        let mut outputs = json!({
            "phase": phase,
            "targets": self.targets,
            "profiles": by_target(&|_| json!(PROFILE)),
        });
        if phase == "started" {
            // A host key fingerprint has 43 characters after its prefix.
            let host_key = format!("SHA256:{:x<43}", "synthetic");
            let host = |name: &str| json!({ "host": format!("{name}.sample.invalid"), "port": 22, "host_key": host_key });
            outputs["hosts"] = json!(by_target(&host));
        } else {
            outputs["advisories"] = json!({});
        }
        outputs
    }

    /// The `outputs` of the line of a check. `seqs` has the `seq` of the line of each read.
    fn check_outputs(&self, check: &Check, finding: bool, seqs: &[u64]) -> Value {
        let needed = check.needed_reads();
        // The first read is `os_release`, which every line uses.
        let used: Vec<u64> = self
            .reads
            .iter()
            .zip(seqs)
            .enumerate()
            .filter(|(index, (key, _))| *index == 0 || needed.contains(key))
            .map(|(_, (_, seq))| *seq)
            .collect();
        let items = if finding {
            json!([{ "key": "synthetic", "fields": [SHORT_VALUE] }])
        } else {
            json!([])
        };
        let mut outputs = json!({
            "check": check.id(),
            "class": match check.class() {
                Class::Reversible => "reversible",
                Class::HumanOnly => "human-only",
            },
            "reason": null,
            "items": items,
            "results": needed.iter().map(read_of).collect::<Vec<_>>(),
            "profile": PROFILE,
            "os_release": DISTRIBUTION,
            "reads": used,
        });
        if self.without_rule > 0 {
            outputs["checks_without_rule"] = json!(self.without_rule);
        }
        outputs
    }
}

fn is_read(key: &ReadKey, fact: &str, argument: &str) -> bool {
    key.fact.name() == fact && key.words.join(" ") == argument
}

/// The fact, the argument and the made-up value of a read.
fn read_of(key: &ReadKey) -> Value {
    let argument = (!key.words.is_empty()).then(|| key.words.join(" "));
    let long = |(fact, argument): &(&str, &str)| is_read(key, fact, argument);
    let value = if key.fact == Fact::OsRelease {
        DISTRIBUTION.to_string()
    } else if LONG_READS.iter().any(long) {
        "synthetic "
            .chars()
            .cycle()
            .take(LONG_VALUE_BYTES)
            .collect()
    } else {
        SHORT_VALUE.to_string()
    };
    json!({ "fact": key.fact.name(), "argument": argument, "value": value })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_of_several_runs_and_files() {
        let out = std::env::temp_dir().join(format!("seawall-library-runs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        // One byte more than one run gives needs a second run, whatever the library holds.
        let one = generate(1, &out, u64::MAX).unwrap();
        assert_eq!((one.runs, one.files), (1, 1));
        std::fs::remove_dir_all(&out).unwrap();
        let (bytes, file_bytes) = (one.bytes + 1, 1024 * 1024);
        let written = generate(bytes, &out, file_bytes).unwrap();
        let files = evidence::record_files(&out).unwrap();
        let sizes: Vec<u64> = files
            .iter()
            .map(|file| std::fs::metadata(file).unwrap().len())
            .collect();
        let fingerprint = evidence::verify_chain(&out);
        std::fs::remove_dir_all(&out).unwrap();
        assert_eq!(fingerprint.unwrap(), written.fingerprint);
        assert_eq!(written.runs, 2);
        assert!(written.bytes >= bytes);
        assert_eq!(sizes.iter().sum::<u64>(), written.bytes);
        assert_eq!(sizes.len() as u64, written.files);
        assert!(sizes.iter().all(|size| *size <= file_bytes), "{sizes:?}");
    }
}
