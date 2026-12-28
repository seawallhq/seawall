//! The case `copy-shelf`: `seawall-copy-fetch` finds the packages of the default machines in the real
//! archives.
//!
//! The rest of the program's rules have tests in crates/copy-fetch. Only this case shows that the
//! archives and the package list of a machine are as those tests have them.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use russh::keys::ssh_key::sha2::{Digest, Sha256};

use crate::tools::Distribution;

/// The time of the whole case, with all its machines.
pub const LIMIT: Duration = Duration::from_secs(8 * 60);
/// The copy whose shelf the program fills.
const COPY: &str = "c-range";
/// A package that no archive has. Its name must never leave the machine.
const IN_HOUSE: &str = "seawall-range-in-house";
/// A run on a pull request takes one package of so many.
const SAMPLE: usize = 10;

/// The packages of a machine, `<name> <architecture> <version>` each, from the value of
/// `package_versions`. All of them, or one of [`SAMPLE`].
pub fn packages(value: &str, all: bool) -> Vec<String> {
    let step = if all { 1 } else { SAMPLE };
    let words = |line: &str| line.split(' ').take(3).collect::<Vec<_>>().join(" ");
    value.lines().step_by(step).map(words).collect()
}

/// The request for the packages of a machine at `now`, `YYYY-MM-DDTHH:MM:SSZ`.
///
/// The in-house package has the day of today on Ubuntu, so the state of `now` is all that it costs. On
/// Debian it costs the lists of 24 months, so it comes only with all packages.
pub fn request(distribution: Distribution, packages: &[String], all: bool, now: &str) -> String {
    let time = now.replace(['-', ':'], "");
    let debian = matches!(
        distribution,
        Distribution::Debian12 | Distribution::Debian13
    );
    let mut text = format!(
        "seawall-copy-fetch 1\ncopy {COPY}\nrelease {}\narch amd64\ntime {time}\n",
        distribution.machines_value()
    );
    for package in packages {
        text.push_str(&format!("package {package} -\n"));
    }
    if all || !debian {
        let day = if debian { "-" } else { &time[..8] };
        text.push_str(&format!("package {IN_HOUSE} amd64 1.0-1 {day}\n"));
    }
    text + "end\n"
}

/// Checks the report of a request, the shelf in `shelves` and the lines about what was sent. Gives a
/// line for the log.
pub fn check(request: &str, report: &str, sent: &str, shelves: &Path) -> Result<String, String> {
    if sent.contains(IN_HOUSE) {
        return Err(format!("the name {IN_HOUSE} was sent"));
    }
    if !report.ends_with("\nend\n") {
        return Err(format!("the report has no end: {report:.300}"));
    }
    let (mut exact, mut later, mut gaps) = (0, 0, Vec::new());
    let wanted: Vec<&str> = request
        .lines()
        .filter_map(|line| line.strip_prefix("package "))
        .collect();
    let mut lines = report.lines().filter(|line| line.starts_with("package "));
    for package in &wanted {
        // Without the day.
        let start = package
            .rsplit_once(' ')
            .map_or(*package, |(start, _)| start);
        let line = lines.next().unwrap_or_default();
        let rest = line
            .strip_prefix("package ")
            .and_then(|line| line.strip_prefix(start))
            .ok_or_else(|| format!("the report has {line:?} for {start}"))?;
        let words: Vec<&str> = rest.split_ascii_whitespace().collect();
        let (path, sha256, size) = match words[..] {
            ["exact", path, sha256, size] => {
                exact += 1;
                (path, sha256, size)
            }
            ["later", _, path, sha256, size] => {
                later += 1;
                (path, sha256, size)
            }
            ["gap", "unknown_name" | "no_version" | "not_in_archive"] => {
                gaps.push(format!("{start}: {}", words[1]));
                continue;
            }
            _ => return Err(format!("the report has {line:?}")),
        };
        if start.starts_with(IN_HOUSE) {
            return Err(format!("the report has {line:?}"));
        }
        let file = std::fs::read(shelves.join(COPY).join(path))
            .map_err(|e| format!("the shelf has no {path}: {e}"))?;
        let digest: String = Sha256::digest(&file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if digest != sha256 || file.len().to_string() != size {
            return Err(format!("{path} on the shelf is not the one of the report"));
        }
    }
    if let Some(line) = lines.next() {
        return Err(format!("the report has {line:?} too"));
    }
    // A report of gaps only would pass the checks above.
    if exact * 2 < wanted.len() {
        let gaps = gaps.join(", ");
        return Err(format!(
            "only {exact} of {} packages were found, {gaps:.1000}",
            wanted.len()
        ));
    }
    Ok(format!(
        "{exact} exact, {later} later, {} gaps ({})",
        gaps.len(),
        gaps.join(", ")
    ))
}

/// How far a run came: the states that it asked for and the bytes on its shelf.
pub fn progress(sent: &str, shelves: &Path) -> String {
    let states: BTreeSet<&str> = sent
        .lines()
        .filter_map(|line| line.split_once("/dists/"))
        .filter_map(|(start, _)| start.rsplit('/').next())
        .collect();
    format!("{} states, {} bytes", states.len(), bytes(shelves))
}

/// The bytes of the files below a folder. One that goes away meanwhile does not count.
fn bytes(folder: &Path) -> u64 {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    entries
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => bytes(&entry.path()),
            _ => entry.metadata().map_or(0, |meta| meta.len()),
        })
        .sum()
}

#[cfg(target_os = "linux")]
pub mod linux {
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use protocol::plan_block::format_utc;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;
    use tokio::task::JoinSet;

    use super::{LIMIT, check, packages, progress, request};
    use crate::linux::{inspect, load_key, read_scope};
    use crate::tools::{Ctx, Outcome, Role};
    use crate::{Account, check_all};

    /// One run of the program.
    struct Run {
        machine: String,
        request: String,
        shelves: PathBuf,
        log: PathBuf,
    }

    /// `copy-shelf`: the program puts the packages of each chosen default machine on a shelf, or names
    /// each gap. The machines run at the same time.
    pub async fn copy_shelf(ctx: &Ctx) -> Result<Outcome, String> {
        let start = Instant::now();
        let targets = read_scope(&ctx.run)?;
        let key = load_key(&ctx.run, Account::Read)?;
        let seconds = SystemTime::now().duration_since(UNIX_EPOCH);
        let seconds = seconds.map_err(|e| format!("the clock is wrong: {e}"))?;
        let now = format_utc(seconds.as_secs()).map_err(|_| "the clock is wrong".to_string())?;
        let mut runs = Vec::new();
        for machine in ctx.of(&[Role::Default]) {
            let target = targets.iter().find(|t| t.name == machine.name);
            let target = target.ok_or_else(|| format!("{} is no target", machine.name))?;
            let value = inspect(target, key.clone(), "inspect package_versions").await?;
            let value = String::from_utf8(value).map_err(|_| "the packages are not UTF-8")?;
            let packages = packages(&value, check_all());
            let shelves = ctx.path(&format!("shelves-{}", machine.name));
            std::fs::create_dir(&shelves)
                .map_err(|e| format!("cannot create {}: {e}", shelves.display()))?;
            runs.push(Run {
                request: request(machine.distribution, &packages, check_all(), &now),
                log: ctx.path(&format!("copy-fetch-{}.log", machine.name)),
                machine: machine.name.clone(),
                shelves,
            });
        }
        let program = ctx.bins()?.copy_fetch();
        let mut set = JoinSet::new();
        for run in runs {
            set.spawn(one(program.clone(), run, start));
        }
        while let Some(result) = set.join_next().await {
            println!(
                "range-test: copy-shelf: {}",
                result.map_err(|e| format!("a run ended: {e}"))??
            );
        }
        Ok(Outcome::Done)
    }

    async fn one(program: PathBuf, run: Run, start: Instant) -> Result<String, String> {
        let machine = &run.machine;
        let named = |e: std::io::Error| format!("{machine}: {}: {e}", program.display());
        let log = std::fs::File::create(&run.log).map_err(named)?;
        let mut child = Command::new(&program)
            .arg("--shelf")
            .arg(&run.shelves)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .map_err(named)?;
        let mut input = child.stdin.take().ok_or("no standard input")?;
        let ended = async {
            input.write_all(run.request.as_bytes()).await?;
            drop(input);
            child.wait_with_output().await
        };
        let ended = tokio::time::timeout_at((start + LIMIT).into(), ended).await;
        let sent = std::fs::read_to_string(&run.log).map_err(named)?;
        let progress = progress(&sent, &run.shelves);
        let seconds = start.elapsed().as_secs();
        let Ok(ended) = ended else {
            return Err(format!(
                "{machine}: the archives were too slow: {progress} in {seconds} seconds"
            ));
        };
        let output = ended.map_err(named)?;
        let report = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            return Err(format!("{machine}: {}: {report:.500}", output.status));
        }
        let found = check(&run.request, &report, &sent, &run.shelves)
            .map_err(|e| format!("{machine}: {e}"))?;
        Ok(format!("{machine}: {found}, {progress}, {seconds} seconds"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str =
        "bash amd64 5.2-1 bash 5.2-1 installed\nzlib1g amd64 1:1.3 zlib 1:1.3 installed";

    #[test]
    fn a_request_has_the_packages_and_sometimes_the_in_house_one() {
        assert_eq!(packages(VALUE, false), ["bash amd64 5.2-1"]);
        let packages = packages(VALUE, true);
        let of = |distribution, all| request(distribution, &packages, all, "2026-12-28T10:11:12Z");
        let start = "seawall-copy-fetch 1\ncopy c-range\nrelease debian 13\narch amd64\ntime 20261228T101112Z\npackage bash amd64 5.2-1 -\npackage zlib1g amd64 1:1.3 -\n";
        assert_eq!(of(Distribution::Debian13, false), format!("{start}end\n"));
        let all = of(Distribution::Debian13, true);
        assert_eq!(
            all,
            format!("{start}package {IN_HOUSE} amd64 1.0-1 -\nend\n")
        );
        let ubuntu = of(Distribution::Ubuntu2204, false);
        assert!(ubuntu.contains("release ubuntu 22.04\n"));
        assert!(ubuntu.ends_with(&format!("{IN_HOUSE} amd64 1.0-1 20261228\nend\n")));
    }

    #[test]
    fn a_wrong_report_fails() {
        let shelves = std::env::temp_dir().join(format!("seawall-shelf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&shelves);
        std::fs::create_dir_all(shelves.join(COPY)).unwrap();
        std::fs::write(shelves.join(COPY).join("a.deb"), "abc").unwrap();
        let sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let request = request(
            Distribution::Ubuntu2404,
            &packages(VALUE, true),
            true,
            "2026-12-28T10:11:12Z",
        );
        let bash = format!("package bash amd64 5.2-1 exact a.deb {sum} 3\n");
        let zlib = format!("package zlib1g amd64 1:1.3 exact a.deb {sum} 3\n");
        let gap = format!("package {IN_HOUSE} amd64 1.0-1 gap unknown_name\n");
        let good = format!("seawall-copy-fetch 1\n{bash}{zlib}{gap}end\n");
        let of = |report: &str, sent: &str| check(&request, report, sent, &shelves);
        assert!(
            of(&good, "")
                .unwrap()
                .starts_with("2 exact, 0 later, 1 gaps")
        );
        for (report, sent) in [
            (good.clone(), format!("GET /mr/binary/{IN_HOUSE}/")),
            (good.replace("\nend\n", "\n"), String::new()),
            (good.replace(&bash, ""), String::new()),
            (good.replace(&bash, &format!("{bash}{bash}")), String::new()),
            (good.replace(" a.deb", " b.deb"), String::new()),
            (good.replace("ba78", "ba79"), String::new()),
            (good.replace("unknown_name", "search_limit"), String::new()),
            (good.replace(" exact ", " later 9 "), String::new()),
        ] {
            assert!(of(&report, &sent).is_err(), "{report}");
        }
        std::fs::remove_dir_all(&shelves).unwrap();
    }
}
