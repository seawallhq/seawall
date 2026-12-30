//! Tests of seawall-library record-sample, which read its record as a reader of Seawall does.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A fresh temporary folder, removed when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!(
            "seawall-library-sample-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(bytes: &[&str], out: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_seawall-library"))
        .arg("record-sample")
        .args(bytes)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap()
}

#[test]
fn the_smallest_record_is_one_complete_synthetic_run() {
    let dir = Temp::new("one");
    let out = dir.0.join("record");
    let output = run(&["--bytes", "1"], &out);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let mut lines = Vec::new();
    let last = evidence::read_chain(&out, |line| lines.push(line)).unwrap();
    let bytes: u64 = evidence::record_files(&out)
        .unwrap()
        .iter()
        .map(|file| fs::metadata(file).unwrap().len())
        .sum();
    let printed = String::from_utf8(output.stdout).unwrap();
    let start = format!("synthetic record: {bytes} bytes, {} lines, ", lines.len());
    assert!(printed.starts_with(&start), "{printed}");
    let end = format!(" 1 runs, last fingerprint {last}\n");
    assert!(printed.ends_with(&end), "{printed}");
    for line in &lines {
        assert_eq!(line["installation"], "synthetic-sample");
    }
    let phases: Vec<_> = lines
        .iter()
        .filter(|line| line["kind"] == "run")
        .map(|line| (&line["corr"], line["outputs"]["phase"].as_str().unwrap()))
        .collect();
    let corr = &lines[0]["corr"];
    assert_eq!(phases, [(corr, "started"), (corr, "complete")]);
    assert_eq!(lines.last().unwrap()["outputs"]["phase"], "complete");
}

#[test]
fn refusals_change_nothing() {
    let dir = Temp::new("refused");
    let there = dir.0.join("there");
    fs::create_dir(&there).unwrap();
    fs::write(there.join("evidence-000001.jsonl"), "kept\n").unwrap();
    let new = dir.0.join("new");
    for (bytes, out, code, reason) in [
        (&["--bytes", "1"][..], &there, 1, "the folder --out: "),
        (&["--bytes", "0"], &new, 1, "--bytes is not a whole number"),
        (&[], &new, 2, "usage: "),
    ] {
        let output = run(bytes, out);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(code), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(output.stdout.is_empty());
        assert!(!new.exists());
        let kept: Vec<_> = fs::read_dir(&there).unwrap().collect();
        assert_eq!(kept.len(), 1);
        let text = fs::read_to_string(there.join("evidence-000001.jsonl")).unwrap();
        assert_eq!(text, "kept\n");
    }
}
