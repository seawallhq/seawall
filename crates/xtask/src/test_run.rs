//! `xtask test-run`: the runner that `scripts/check.sh` gives cargo for its test binaries. It
//! writes each test into a ledger and starts the binary, so that no test runs twice in one run of
//! `check.sh`. With `--only`, it leaves out the binaries that a change cannot affect.

use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{Failure, fail};

/// What happens to a test that the ledger already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The binary does not start.
    Refuse,
    /// The binary starts without the test.
    Skip,
}

/// The parsed arguments of `test-run`.
#[derive(Debug, PartialEq, Eq)]
pub struct TestRun {
    pub ledger: String,
    pub mode: Mode,
    /// The file with the test programs that run, one on each line: `<package>` or
    /// `<package>/<program>`. Without it, every program runs.
    pub only: Option<String>,
    pub program: String,
    pub args: Vec<String>,
}

impl TestRun {
    /// Parses the arguments after the subcommand. The error is the reason of a usage error.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let (ledger, mode, only, program, args) = match args {
            [ledger, mode, option, only, program, args @ ..] if option == "--only" => {
                (ledger, mode, Some(only.clone()), program, args)
            }
            [ledger, mode, program, args @ ..] if program != "--only" => {
                (ledger, mode, None, program, args)
            }
            _ => return Err("test-run needs a ledger, a mode and a test binary".to_string()),
        };
        let mode = match mode.as_str() {
            "refuse" => Mode::Refuse,
            "skip" => Mode::Skip,
            other => return Err(format!("unknown mode: {other}")),
        };
        // `--exact`, which `skip` adds, changes what a filter means, so a test could be lost.
        if mode == Mode::Skip && !args.is_empty() {
            return Err("test-run skip takes no argument for the test binary".to_string());
        }
        Ok(Self {
            ledger: ledger.clone(),
            mode,
            only,
            program: program.clone(),
            args: args.to_vec(),
        })
    }

    /// Lists the tests of the binary, writes the new ones into the ledger and becomes the binary.
    /// It returns only on a failure, or for a binary that `--only` leaves out.
    pub fn run(&self) -> Result<(), Failure> {
        let package = std::env::var("CARGO_PKG_NAME")
            .map_err(|_| fail("CARGO_PKG_NAME is not set: cargo starts test-run".to_string()))?;
        let ledger = match fs::read_to_string(&self.ledger) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
            Err(err) => return Err(fail(format!("cannot read {}: {err}", self.ledger))),
        };
        let binary = binary_name(&self.program).map_err(fail)?;
        let only = match &self.only {
            Some(path) => Some(
                fs::read_to_string(path)
                    .map_err(|err| fail(format!("cannot read {path}: {err}")))?,
            ),
            None => None,
        };
        let runs = is_selected(only.as_deref(), &package, binary);
        let listed = if runs { self.list()? } else { Vec::new() };
        let plan = plan(&ledger, &package, binary, &listed, self.mode).map_err(fail)?;
        let write = |err| fail(format!("cannot write {}: {err}", self.ledger));
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.ledger)
            .and_then(|mut file| file.write_all(plan.lines.as_bytes()))
            .map_err(write)?;
        // The empty write above made the ledger, which shows check.sh that cargo used this runner.
        if !runs {
            println!("left out: {package} {binary}, the change cannot affect it");
            return Ok(());
        }
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        if !plan.skip.is_empty() {
            cmd.arg("--exact");
            for test in plan.skip {
                cmd.args(["--skip", test]);
            }
        }
        Err(fail(format!(
            "cannot start {}: {}",
            self.program,
            cmd.exec()
        )))
    }

    /// The names of the tests that the binary runs with these arguments.
    fn list(&self) -> Result<Vec<String>, Failure> {
        let output = Command::new(&self.program)
            .args(&self.args)
            .args(["--list", "--format", "terse"])
            .stderr(Stdio::inherit())
            .output()
            .map_err(|err| fail(format!("cannot start {}: {err}", self.program)))?;
        if !output.status.success() {
            return Err(fail(format!(
                "cannot list the tests of {}: {}",
                self.program, output.status
            )));
        }
        let text = String::from_utf8(output.stdout)
            .map_err(|_| fail(format!("the test list of {} is not UTF-8", self.program)))?;
        Ok(text
            .lines()
            .filter_map(|line| line.strip_suffix(": test"))
            .map(str::to_string)
            .collect())
    }
}

/// The file name of a test binary without the `-<16 hex digits>` that cargo adds. Cargo starts a
/// doc test as `rust_out`, which names no test, so such a program is an error.
fn binary_name(program: &str) -> Result<&str, String> {
    let file = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str());
    file.and_then(|name| name.rsplit_once('-'))
        .filter(|(_, hash)| hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|(name, _)| name)
        .ok_or_else(|| {
            format!("{program} has no name to count its tests by: write a doc test as a #[test]")
        })
}

/// Whether a test program is among the lines of the file of `--only`.
fn is_selected(only: Option<&str>, package: &str, binary: &str) -> bool {
    only.is_none_or(|only| {
        only.lines().any(|line| match line.split_once('/') {
            Some(program) => program == (package, binary),
            None => line == package,
        })
    })
}

/// What `test-run` does with one binary.
#[derive(Debug, PartialEq, Eq)]
struct Plan<'a> {
    /// The lines that the ledger gets.
    lines: String,
    /// The tests that the binary leaves out.
    skip: Vec<&'a str>,
}

/// How many tests a refusal names.
const NAMED: usize = 10;

/// Compares the listed tests of a binary with the ledger. The ledger has one line for each test:
/// package, binary and test name, with a tab between them. The error is the reason of a refusal.
fn plan<'a>(
    ledger: &str,
    package: &str,
    binary: &str,
    listed: &'a [String],
    mode: Mode,
) -> Result<Plan<'a>, String> {
    let mut known = HashSet::new();
    for line in ledger.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [in_package, in_binary, test] = fields[..] else {
            return Err(format!("the ledger has a line without 3 fields: {line}"));
        };
        if in_package == package && in_binary == binary {
            known.insert(test);
        }
    }
    let (old, new): (Vec<&str>, Vec<&str>) = listed
        .iter()
        .map(String::as_str)
        .partition(|test| known.contains(test));
    if mode == Mode::Refuse && !old.is_empty() {
        let mut reasons: Vec<String> = old
            .iter()
            .take(NAMED)
            .map(|test| format!("{package} {binary} {test} runs twice"))
            .collect();
        if old.len() > NAMED {
            reasons.push(format!("{} more tests run twice", old.len() - NAMED));
        }
        return Err(reasons.join("\nxtask: "));
    }
    Ok(Plan {
        lines: new
            .iter()
            .map(|test| format!("{package}\t{binary}\t{test}\n"))
            .collect(),
        skip: old,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fault: a test is lost, or a double run passes.
    #[test]
    fn a_known_test_is_refused_or_left_out_and_every_other_test_runs() {
        let bin = "/t/debug/deps/bin-0123456789abcdef";
        let many: Vec<String> = (0..12).map(|n| format!("t{n:02}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let many_known: String = many.iter().map(|t| format!("pkg\tbin\t{t}\n")).collect();
        let many_refused = (0..10)
            .map(|n| format!("pkg bin t{n:02} runs twice\nxtask: "))
            .collect::<String>()
            + "2 more tests run twice";
        // The ledger, the binary, its tests and the mode, then the new lines of the ledger with the
        // tests left out, or the refusal.
        type Row<'a> = (
            &'a str,
            &'a str,
            &'a [&'a str],
            Mode,
            Result<(&'a str, &'a [&'a str]), &'a str>,
        );
        let rows: &[Row] = &[
            (
                "",
                bin,
                &["a", "b"],
                Mode::Refuse,
                Ok(("pkg\tbin\ta\npkg\tbin\tb\n", &[])),
            ),
            ("", bin, &["a"], Mode::Skip, Ok(("pkg\tbin\ta\n", &[]))),
            (
                "pkg\tbin\ta\n",
                bin,
                &["a", "b"],
                Mode::Refuse,
                Err("pkg bin a runs twice"),
            ),
            (
                &many_known,
                bin,
                &many,
                Mode::Refuse,
                Err(many_refused.as_str()),
            ),
            // A name that starts with a known name is another test.
            (
                "pkg\tbin\ta\n",
                bin,
                &["a", "a_b"],
                Mode::Skip,
                Ok(("pkg\tbin\ta_b\n", &["a"])),
            ),
            // The same name in another binary or package is another test.
            (
                "pkg\tother\ta\nother\tbin\ta\n",
                bin,
                &["a"],
                Mode::Refuse,
                Ok(("pkg\tbin\ta\n", &[])),
            ),
            (
                "pkg\tbin\n",
                bin,
                &["a"],
                Mode::Skip,
                Err("the ledger has a line without 3 fields: pkg\tbin"),
            ),
            (
                "",
                "/tmp/rustdoctest/rust_out",
                &[],
                Mode::Skip,
                Err(
                    "/tmp/rustdoctest/rust_out has no name to count its tests by: write a doc test as a #[test]",
                ),
            ),
        ];
        for (ledger, program, listed, mode, want) in rows {
            let listed: Vec<String> = listed.iter().map(|t| (*t).to_string()).collect();
            let got = binary_name(program)
                .and_then(|binary| plan(ledger, "pkg", binary, &listed, *mode))
                .map(|plan| (plan.lines, plan.skip));
            let want = want
                .map(|(lines, skip)| (lines.to_string(), skip.to_vec()))
                .map_err(str::to_string);
            assert_eq!(got, want, "{ledger:?} {program} {listed:?} {mode:?}");
        }
    }

    /// Fault: a program that is not selected runs, or a selected one is lost, in either mode.
    #[test]
    fn only_the_selected_programs_run() {
        let lines = "whole\npkg/one\n";
        let rows = [
            (Some(lines), "whole", "any", true),
            (Some(lines), "pkg", "one", true),
            (Some(lines), "pkg", "one_more", false),
            (Some(lines), "one", "one", false),
            (Some(lines), "who", "le", false),
            (Some(""), "whole", "any", false),
            (None, "pkg", "two", true),
        ];
        for (only, package, binary, want) in rows {
            assert_eq!(
                is_selected(only, package, binary),
                want,
                "{only:?} {package} {binary}"
            );
        }
        for mode in ["refuse", "skip"] {
            let words = ["ledger", mode, "--only", "list", "bin"].map(str::to_string);
            let run = TestRun::parse(&words).unwrap();
            assert_eq!(
                (run.only.as_deref(), run.program.as_str()),
                (Some("list"), "bin")
            );
            assert!(TestRun::parse(&words[..4]).is_err());
        }
    }
}
