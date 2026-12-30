//! `xtask test-run`: the runner that `scripts/check.sh` gives cargo for its test binaries. It
//! writes each test into a ledger and starts the binary, so that no test runs twice in one run of
//! `check.sh`. With `--only`, it leaves out the binaries that a change cannot affect. With
//! `--part`, it runs the binaries of one part of a divided run, and writes the tests of the others
//! into the ledger with the part that runs them. `scripts/check-parts.sh` compares the ledgers.

use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{Failure, fail};

/// The parts of `scripts/lib/parts.sh` that run the step `test`, with the packages of each. The
/// division follows the measured run times. A package that no part names is in `REST`.
const PARTS: [(&str, &[&str]); 3] = [
    ("tests-1", &["gateway", "protocol"]),
    (REST, &[]),
    // This part also runs the steps test-faults and test-ranges.
    ("tests-3", &["helper"]),
];
const REST: &str = "tests-2";

/// The fourth field of a ledger line: no part runs the test, because the change cannot affect it.
const LEFT_OUT: &str = "left-out";

/// The part that runs the tests of a package.
fn part_of(package: &str) -> &'static str {
    PARTS
        .iter()
        .find(|(_, packages)| packages.contains(&package))
        .map_or(REST, |(part, _)| part)
}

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
    /// The part of a divided run. Without it, the run is not divided.
    pub part: Option<String>,
    pub program: String,
    pub args: Vec<String>,
}

impl TestRun {
    /// Parses the arguments after the subcommand. The error is the reason of a usage error.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let missing = || "test-run needs a ledger, a mode and a test binary".to_string();
        let [ledger, mode, rest @ ..] = args else {
            return Err(missing());
        };
        let (only, rest) = option("--only", rest);
        let (part, rest) = option("--part", rest);
        let [program, args @ ..] = rest else {
            return Err(missing());
        };
        if program.starts_with("--") {
            return Err(missing());
        }
        if let Some(part) = &part
            && !PARTS.iter().any(|(name, _)| name == part)
        {
            return Err(format!("unknown part: {part}"));
        }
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
            part,
            program: program.clone(),
            args: args.to_vec(),
        })
    }

    /// Lists the tests of the binary, writes the new ones into the ledger and becomes the binary.
    /// It returns only on a failure, or for a binary that `--only` or `--part` leaves out.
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
        let owner = owner(self.part.as_deref(), only.as_deref(), &package, binary);
        // A divided run also lists the tests that it leaves out, so that the ledgers of all parts can be compared.
        let listed = if owner.is_none() || self.part.is_some() {
            self.list()?
        } else {
            Vec::new()
        };
        let plan = plan(&ledger, &package, binary, &listed, self.mode, owner).map_err(fail)?;
        let write = |err| fail(format!("cannot write {}: {err}", self.ledger));
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.ledger)
            .and_then(|mut file| file.write_all(plan.lines.as_bytes()))
            .map_err(write)?;
        // The empty write above made the ledger, which shows check.sh that cargo used this runner.
        match owner {
            Some(LEFT_OUT) => {
                println!("left out: {package} {binary}, the change cannot affect it");
                return Ok(());
            }
            Some(part) => {
                println!("left out: {package} {binary}, the part {part} runs it");
                return Ok(());
            }
            None => {}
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

/// Takes an option with its value from the start of the arguments.
fn option<'a>(name: &str, args: &'a [String]) -> (Option<String>, &'a [String]) {
    match args {
        [word, value, rest @ ..] if word == name => (Some(value.clone()), rest),
        _ => (None, args),
    }
}

/// Why this run leaves a test program out: `LEFT_OUT`, or the part that runs it. `None` means that
/// this run starts it.
fn owner(
    part: Option<&str>,
    only: Option<&str>,
    package: &str,
    binary: &str,
) -> Option<&'static str> {
    let owner = part_of(package);
    if part.is_some_and(|part| part != owner) {
        Some(owner)
    } else if is_selected(only, package, binary) {
        None
    } else {
        Some(LEFT_OUT)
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
/// package, binary and test name, with a tab between them. A test that this run leaves out has a
/// fourth field, `owner`. The error is the reason of a refusal.
fn plan<'a>(
    ledger: &str,
    package: &str,
    binary: &str,
    listed: &'a [String],
    mode: Mode,
    owner: Option<&str>,
) -> Result<Plan<'a>, String> {
    let mut known = HashSet::new();
    for line in ledger.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let ([in_package, in_binary, test] | [in_package, in_binary, test, _]) = fields[..] else {
            return Err(format!(
                "the ledger has a line without 3 or 4 fields: {line}"
            ));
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
    let owner = owner.map_or(String::new(), |owner| format!("\t{owner}"));
    Ok(Plan {
        lines: new
            .iter()
            .map(|test| format!("{package}\t{binary}\t{test}{owner}\n"))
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
            // A test that another part runs does not run here, in a build with a feature either.
            (
                "pkg\tbin\ta\ttests-1\n",
                bin,
                &["a", "b"],
                Mode::Skip,
                Ok(("pkg\tbin\tb\n", &["a"])),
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
                Err("the ledger has a line without 3 or 4 fields: pkg\tbin"),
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
                .and_then(|binary| plan(ledger, "pkg", binary, &listed, *mode, None))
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

    /// Fault: no part or two parts run a program, or a left-out test looks like one that ran.
    #[test]
    fn each_program_runs_in_one_part() {
        for package in ["gateway", "protocol", "helper", "checks", "a-new-crate"] {
            let runs: Vec<&str> = PARTS
                .iter()
                .map(|(part, _)| *part)
                .filter(|part| owner(Some(part), None, package, "bin").is_none())
                .collect();
            assert_eq!(runs, [part_of(package)], "{package}");
            for (part, _) in PARTS {
                let other = (part != part_of(package)).then(|| part_of(package));
                assert_eq!(owner(Some(part), None, package, "bin"), other);
                // The part that has the program says that the change cannot affect it.
                assert_eq!(
                    owner(Some(part), Some("other"), package, "bin"),
                    other.or(Some(LEFT_OUT))
                );
            }
            assert_eq!(owner(None, None, package, "bin"), None);
            assert_eq!(owner(None, Some("other"), package, "bin"), Some(LEFT_OUT));
        }
        let listed = ["a".to_string()];
        let left = plan("", "pkg", "bin", &listed, Mode::Refuse, Some("tests-2")).unwrap();
        assert_eq!(left.lines, "pkg\tbin\ta\ttests-2\n");
        let known = plan(&left.lines, "pkg", "bin", &listed, Mode::Refuse, None);
        assert_eq!(known.unwrap_err(), "pkg bin a runs twice");
    }

    /// Fault: the word of an option becomes the test binary, or an unknown part runs nothing.
    #[test]
    fn the_part_follows_the_list_of_the_programs() {
        let parse = |line: &str| {
            let words: Vec<String> = line.split(' ').map(str::to_string).collect();
            TestRun::parse(&words)
        };
        let run = parse("ledger refuse --only list --part tests-1 bin --quiet").unwrap();
        assert_eq!(run.only.as_deref(), Some("list"));
        assert_eq!(run.part.as_deref(), Some("tests-1"));
        assert_eq!((run.program.as_str(), run.args.len()), ("bin", 1));
        assert_eq!(
            parse("ledger skip --part tests-3 bin").unwrap().program,
            "bin"
        );
        for line in [
            "ledger refuse --part tests-1",
            "ledger refuse --part tests-1 --only list bin",
            "ledger refuse --part tests-4 bin",
            "ledger refuse --part shell bin",
            "ledger",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }
}
