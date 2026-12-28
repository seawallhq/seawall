//! What a service did in one run: start, one answer, reload, one more answer and stop. A run with a
//! lock is compared with two free runs, and a part that already differs between those is not
//! compared.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use serde::Serialize;

use crate::inventory::marks_and_program;

/// The result of one command of the unit, as systemd keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ran {
    pub setting: String,
    pub program: String,
    /// `exited`, `killed` or, when the command did not run, `(null)`.
    pub code: String,
    pub status: String,
}

impl Ran {
    fn result(&self) -> String {
        format!("code={} status={}", self.code, self.status)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Run {
    pub name: String,
    /// Each part of the run with its value, such as `reload, exit code`.
    pub parts: Vec<(String, String)>,
    pub commands: Vec<Ran>,
    pub journal: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Comparison {
    pub not_compared: Vec<String>,
    /// The lines that every lock writes, and that are no fault.
    pub expected: Vec<String>,
    pub differences: Vec<String>,
}

/// Reads the `Exec...` lines of `systemctl show`.
pub fn commands(text: &str) -> Result<Vec<Ran>, String> {
    let line = |line: &str| -> Option<Ran> {
        let (setting, rest) = line.split_once("={ path=")?;
        let (program, rest) = rest.split_once(" ; argv[]=")?;
        // The arguments can hold anything, so the result is read from the end.
        let (_, end) = rest.rsplit_once(" ; code=")?;
        let (code, status) = end.strip_suffix(" }")?.split_once(" ; status=")?;
        Some(Ran {
            setting: setting.to_string(),
            program: program.to_string(),
            code: code.to_string(),
            status: status.to_string(),
        })
    };
    text.lines()
        .filter(|l| !l.is_empty())
        // A setting without a command.
        .filter(|l| !l.ends_with('='))
        .map(|l| line(l).ok_or_else(|| format!("systemctl show: unknown line {l:?}")))
        .collect()
}

/// The programs of a unit that run inside its lock. `outside` has the commands that do
/// not, such as `ExecStop=+/usr/bin/a stop`. A program is left out only when each command of the
/// setting that uses it is outside.
pub fn programs_inside(commands: &[Ran], outside: &[String]) -> BTreeSet<String> {
    let outside: Vec<(&str, String)> = outside
        .iter()
        .filter_map(|line| line.split_once('='))
        .map(|(setting, command)| (setting, marks_and_program(command).1))
        .collect();
    let some_inside = |ran: &Ran| {
        let all = commands
            .iter()
            .filter(|c| c.setting == ran.setting && c.program == ran.program);
        let out = outside
            .iter()
            .filter(|(setting, program)| *setting == ran.setting && *program == ran.program);
        all.count() > out.count()
    };
    commands
        .iter()
        .filter(|ran| some_inside(ran))
        .map(|ran| ran.program.clone())
        .collect()
}

/// A journal line without the numbers that change from run to run. The number after `status=` and
/// after `signal` stays.
pub fn without_numbers(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(|c: char| c.is_ascii_digit()) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let end = from.find(|c: char| !c.is_ascii_digit());
        let (number, after) = from.split_at(end.unwrap_or(from.len()));
        let word = before.trim_end_matches([' ', '=']).to_ascii_lowercase();
        if before.ends_with("status=") || word.ends_with("signal") {
            out.push_str(number);
        } else {
            out.push_str("<n>");
        }
        rest = after;
    }
    out + rest
}

/// Whether a journal line tells of something that a lock took away.
fn tells_a_fault(line: &str) -> bool {
    let line = line.to_lowercase();
    let words = [
        "denied",
        "not permitted",
        "read-only",
        "ignoring",
        "signal",
        "code=killed",
        "code=dumped",
    ];
    words.iter().any(|word| line.contains(word))
}

/// The one line that systemd writes for each lock: the entry `uts` of the reviewed list says why.
fn is_expected(line: &str) -> bool {
    line.contains("ProtectHostname=yes") && line.contains("ignoring namespace setup")
}

/// The commands by setting, program and place among equal ones.
fn keyed(commands: &[Ran]) -> BTreeMap<(String, String, usize), &Ran> {
    let mut keyed = BTreeMap::new();
    for ran in commands {
        let mut place = 0;
        while keyed.contains_key(&(ran.setting.clone(), ran.program.clone(), place)) {
            place += 1;
        }
        keyed.insert((ran.setting.clone(), ran.program.clone(), place), ran);
    }
    keyed
}

/// Compares a run with a lock with two free runs.
pub fn compare(free: [&Run; 2], locked: &Run) -> Comparison {
    let mut result = Comparison::default();
    let parts = |run: &Run| run.parts.iter().cloned().collect::<BTreeMap<_, _>>();
    let [first, second, with] = [parts(free[0]), parts(free[1]), parts(locked)];
    let names: BTreeSet<&String> = first
        .keys()
        .chain(second.keys())
        .chain(with.keys())
        .collect();
    let shown = |value: Option<&String>| value.map_or("nothing", String::as_str).to_string();
    for name in names {
        let (a, b, c) = (first.get(name), second.get(name), with.get(name));
        if a != b {
            result.not_compared.push(name.clone());
        } else if a != c {
            let text = format!("{name}: {} free, {} with the lock", shown(a), shown(c));
            result.differences.push(text);
        }
    }

    let [first, second, with] = [
        keyed(&free[0].commands),
        keyed(&free[1].commands),
        keyed(&locked.commands),
    ];
    let keys: BTreeSet<_> = first
        .keys()
        .chain(second.keys())
        .chain(with.keys())
        .collect();
    for key in keys {
        let name = format!("{} {}", key.0, key.1);
        let of = |run: &BTreeMap<_, &Ran>| run.get(key).map(|ran| ran.result());
        let (a, b, c) = (of(&first), of(&second), of(&with));
        if a != b {
            result.not_compared.push(name);
        } else if a.is_none() {
            // A command that only the lock has must work.
            if let Some(c) = c.filter(|c| c != "code=exited status=0") {
                result
                    .differences
                    .push(format!("{name}: {c}, only with the lock"));
            }
        } else if a != c {
            let text = format!(
                "{name}: {} free, {} with the lock",
                shown(a.as_ref()),
                shown(c.as_ref())
            );
            result.differences.push(text);
        }
    }

    let lines = |run: &Run| {
        run.journal
            .iter()
            .map(|l| without_numbers(l))
            .collect::<BTreeSet<_>>()
    };
    let known: BTreeSet<String> = lines(free[0]).union(&lines(free[1])).cloned().collect();
    for line in lines(locked)
        .difference(&known)
        .filter(|l| tells_a_fault(l))
    {
        if is_expected(line) {
            result.expected.push(line.clone());
        } else {
            result.differences.push(format!("journal: {line}"));
        }
    }
    result
}

/// Writes a transcript under a new name first, so that a file with the right name is whole.
pub fn write(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let text = serde_json::to_string_pretty(value).map_err(io::Error::other)?;
    let new = path.with_extension("new");
    fs::write(&new, text + "\n")?;
    fs::rename(new, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STOP: &str = "ExecStop={ path=/sbin/start-stop-daemon ; argv[]=/sbin/start-stop-daemon --pidfile /run/a ; status=0 } ; ignore_errors=yes ; start_time=[x] ; stop_time=[x] ; pid=9 ; code=exited ; status=203 }";

    #[test]
    fn the_result_of_a_command_is_read_from_its_end() {
        let null = "ExecStart={ path=/bin/a ; argv[]=/bin/a ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";
        let ran = commands(&format!("{STOP}\nExecReload=\n{null}\n")).unwrap();
        assert_eq!(ran.len(), 2);
        assert_eq!(ran[0].program, "/sbin/start-stop-daemon");
        assert_eq!(ran[0].result(), "code=exited status=203");
        assert_eq!(ran[1].result(), "code=(null) status=0/0");
        assert!(commands("ExecStop={ path=/bin/a }").is_err());
    }

    #[test]
    fn a_command_outside_the_lock_has_no_program_inside() {
        let text = STOP
            .replace("ExecStop=", "ExecStart=")
            .replace("/sbin/start-stop-daemon", "/bin/a");
        let ran = commands(&format!("{STOP}\n{text}\n")).unwrap();
        let outside = |line: &str| {
            programs_inside(&ran, &[line.to_string()])
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            outside("ExecStop=+-/sbin/start-stop-daemon --quiet"),
            ["/bin/a"]
        );
        assert_eq!(
            outside("ExecStop=\"+/sbin/start-stop-daemon\" --quiet"),
            ["/bin/a"]
        );
        // The same program in another setting still runs inside.
        assert_eq!(
            outside("ExecStart=+/sbin/start-stop-daemon"),
            ["/bin/a", "/sbin/start-stop-daemon"]
        );
        // So does the same program in another command of this setting.
        let twice = commands(&format!("{STOP}\n{STOP}\n")).unwrap();
        let line = "ExecStop=+/sbin/start-stop-daemon --quiet".to_string();
        assert_eq!(
            programs_inside(&twice, std::slice::from_ref(&line)).len(),
            1
        );
        assert!(programs_inside(&twice, &[line.clone(), line]).is_empty());
    }

    #[test]
    fn a_number_in_a_line_counts_only_as_a_result() {
        for (line, plain) in [
            ("pid 12 of 3", "pid <n> of <n>"),
            ("exited, status=203/EXEC", "exited, status=203/EXEC"),
            ("ended by signal 31", "ended by signal 31"),
        ] {
            assert_eq!(without_numbers(line), plain);
        }
    }

    fn run(parts: &[(&str, &str)], commands: &[(&str, &str)], journal: &[&str]) -> Run {
        let ran = |(program, status): &(&str, &str)| Ran {
            setting: "ExecStop".to_string(),
            program: (*program).to_string(),
            code: "exited".to_string(),
            status: (*status).to_string(),
        };
        Run {
            name: String::new(),
            parts: parts
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            commands: commands.iter().map(ran).collect(),
            journal: journal.iter().map(|l| l.to_string()).collect(),
        }
    }

    #[test]
    fn a_run_with_a_lock_differs_only_where_the_free_runs_agree() {
        let free = run(
            &[("status", "200"), ("content", "a"), ("time", "1")],
            &[("/bin/a", "0"), ("/bin/a", "1")],
            &["stopped by signal 15", "worker 7: denied"],
        );
        let again = Run {
            parts: run(
                &[("status", "200"), ("content", "a"), ("time", "2")],
                &[],
                &[],
            )
            .parts,
            ..free.clone()
        };
        let rows: [(&str, Run, &[&str]); 10] = [
            ("the same", free.clone(), &[]),
            (
                "another content with status 200",
                run(
                    &[("status", "200"), ("content", "b"), ("time", "3")],
                    &[("/bin/a", "0"), ("/bin/a", "1")],
                    &[],
                ),
                &["content: a free, b with the lock"],
            ),
            (
                "the second of two equal commands",
                Run {
                    commands: run(&[], &[("/bin/a", "0"), ("/bin/a", "2")], &[]).commands,
                    ..free.clone()
                },
                &["ExecStop /bin/a: code=exited status=1 free, code=exited status=2 with the lock"],
            ),
            (
                "a command that only the lock has, and that works",
                Run {
                    commands: run(
                        &[],
                        &[("/bin/a", "0"), ("/bin/a", "1"), ("/bin/b", "0")],
                        &[],
                    )
                    .commands,
                    ..free.clone()
                },
                &[],
            ),
            (
                "one that fails",
                Run {
                    commands: run(
                        &[],
                        &[("/bin/a", "0"), ("/bin/a", "1"), ("/bin/b", "1")],
                        &[],
                    )
                    .commands,
                    ..free.clone()
                },
                &["ExecStop /bin/b: code=exited status=1, only with the lock"],
            ),
            (
                "a command that is gone",
                Run {
                    commands: run(&[], &[("/bin/a", "0")], &[]).commands,
                    ..free.clone()
                },
                &["ExecStop /bin/a: code=exited status=1 free, nothing with the lock"],
            ),
            (
                "a known line of another process",
                Run {
                    journal: vec!["worker 8: denied".to_string()],
                    ..free.clone()
                },
                &[],
            ),
            (
                "each word",
                Run {
                    journal: [
                        "Not permitted",
                        "a read-only disk",
                        "ignoring b",
                        "stopped by signal 31",
                        "started",
                    ]
                    .map(str::to_string)
                    .to_vec(),
                    ..free.clone()
                },
                &[
                    "journal: Not permitted",
                    "journal: a read-only disk",
                    "journal: ignoring b",
                    "journal: stopped by signal 31",
                ],
            ),
            (
                "a process that the kernel killed",
                Run {
                    journal: vec!["exited, code=dumped, status=31/SYS".to_string()],
                    ..free.clone()
                },
                &["journal: exited, code=dumped, status=31/SYS"],
            ),
            (
                "the line of each lock",
                Run {
                    journal: vec![
                        "ProtectHostname=yes is configured, ignoring namespace setup.".to_string(),
                    ],
                    ..free.clone()
                },
                &[],
            ),
        ];
        for (name, locked, differences) in rows {
            let result = compare([&free, &again], &locked);
            assert_eq!(result.differences, differences, "{name}");
            assert_eq!(result.not_compared, ["time"], "{name}");
        }
    }
}
