//! The case `feed-service`: the packaged units, users and configuration of the daily download of security
//! data work on the systemd of each distribution, and `seawall-fetch.service` has every limit of its unit
//! file. The scripts and the probe are in `feed_service/`. The comparisons are portable, with unit tests.
//! The case is Linux only, as the range is.

use std::time::Duration;

use serde_json::Value;

/// The unit file, whose values the machine must show.
const UNIT: &str = include_str!("../../../packaging/seawall-fetch.service");
/// The guide, whose commands for a machine without internet access the case runs.
const GUIDE: &str = include_str!("../../../docs/install.md");

pub const BACK_SCRIPT: &str = include_str!("feed_service/back.sh");
pub const INSTALL_SCRIPT: &str = include_str!("feed_service/install.sh");
pub const SERVER_SCRIPT: &str = include_str!("feed_service/server.sh");
pub const KEPT_SCRIPT: &str = include_str!("feed_service/kept.sh");
pub const PROBE_SCRIPT: &str = include_str!("feed_service/probe.sh");
pub const COMPARE_SCRIPT: &str = include_str!("feed_service/compare.sh");
pub const FAILED_SCRIPT: &str = include_str!("feed_service/failed.sh");
pub const TIMER_SCRIPT: &str = include_str!("feed_service/timer.sh");
pub const OFFLINE_SCRIPT: &str = include_str!("feed_service/offline.sh");
pub const REAL_SCRIPT: &str = include_str!("feed_service/real.sh");
pub const SEEN_SCRIPT: &str = include_str!("feed_service/seen.sh");
/// The server of the case, and the program in the place of `seawall-fetch`.
pub const SERVER_PROGRAM: &str = include_str!("feed_service/server.py");
pub const PROBE_PROGRAM: &str = include_str!("feed_service/probe.py");

/// The time of the case on a machine, and the least of it that the real feeds get.
const BUDGET: Duration = Duration::from_secs(6 * 60);
const LEAST: Duration = Duration::from_secs(90);

/// How long the run with the real feeds may take after the other parts took `before`, or `None` when it is
/// left out. Beside another case, the machine can be slower, and that must not leave it out. So it then gets
/// at least [`LEAST`].
pub fn time_for_real_feeds(before: Duration, beside: bool) -> Option<Duration> {
    let left = BUDGET.saturating_sub(before);
    if beside {
        return Some(left.max(LEAST));
    }
    (left >= LEAST).then_some(left)
}

/// What the probe tries, in the order of `ROWS` in `probe.py`, and what it must print.
pub const ROWS: [(&str, &str); 32] = [
    ("read a key", "no"),
    ("list the record", "no"),
    ("read an open file in /var/lib/seawall", "no"),
    ("read the scope file", "no"),
    ("list /home", "no"),
    ("write in an open folder in /etc", "no"),
    ("write in an open folder in /usr", "no"),
    ("write in an open folder in /var/lib", "no"),
    ("write in the kept copy of the gateway", "no"),
    ("connect to the socket of the gateway", "no"),
    ("open an AF_UNIX socket", "no"),
    ("open an AF_NETLINK socket", "no"),
    ("open a raw socket", "no"),
    ("hold a capability", "no"),
    ("make a namespace", "no"),
    ("map writable and executable memory", "no"),
    ("live after clock_settime", "no"),
    ("run a 32-bit program", "no"),
    ("change the personality", "no"),
    ("set the set-user-ID bit", "no"),
    ("read a file in /tmp of the machine", "no"),
    ("see a block device", "no"),
    ("see process 1", "no"),
    ("list the kernel modules", "no"),
    ("be in the UTS namespace of the machine", "no"),
    ("have a writable /proc/sys", "no"),
    ("have a writable /sys/fs/cgroup", "no"),
    ("have another memory limit than 512 MiB", "no"),
    ("read the configuration", "yes"),
    ("write in the feed folder", "yes"),
    ("open a TCP connection", "yes"),
    ("ask the resolver", "yes"),
];

/// Checks the output of [`PROBE_SCRIPT`], and says whether the kernel runs a 32-bit program at all. Without
/// that, the row about it shows nothing, and only the comparison covers its key. The script fails when the
/// kernel is built for 32-bit programs and does not run this one.
pub fn rows(output: &str) -> Result<bool, String> {
    let mut lines = output.lines();
    let ia32 = match lines.next() {
        Some("ia32 yes") => true,
        Some("ia32 no") => false,
        other => return Err(format!("{other:?} is no line about 32-bit programs")),
    };
    let mut wrong = Vec::new();
    for (number, (row, word)) in (1..).zip(ROWS) {
        let want = format!("{number} {word}");
        let got = lines.next().unwrap_or("no line");
        if got != want {
            wrong.push(format!("{row}: {got:?}, not {want:?}"));
        }
    }
    wrong.extend(lines.next().map(|line| format!("one more line {line:?}")));
    if wrong.is_empty() {
        Ok(ia32)
    } else {
        Err(wrong.join("; "))
    }
}

/// The lines of `systemctl show` that the unit file asks for: each key with the value `yes`, and the keys
/// with another value that systemd shows in the same or in a known form.
pub fn wanted_values() -> Vec<String> {
    const SAME_FORM: [&str; 6] = [
        "UMask",
        "StateDirectoryMode",
        "ProtectSystem",
        "ProtectProc",
        "SystemCallArchitectures",
        "CapabilityBoundingSet",
    ];
    UNIT.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .filter_map(|(key, value)| match (key, value) {
            ("TimeoutStartSec", _) => Some(format!("TimeoutStartUSec={value}")),
            ("MemoryMax", "512M") => Some(format!("MemoryMax={}", 512 * 1024 * 1024)),
            // Another value has no known form, so the comparison names it.
            ("MemoryMax", _) => Some(format!("MemoryMax={value}")),
            _ if value == "yes" || SAME_FORM.contains(&key) => Some(format!("{key}={value}")),
            _ => None,
        })
        .collect()
}

/// The keys of [`wanted_values`], as `systemctl show -p` takes them.
pub fn wanted_keys() -> String {
    let keys: Vec<String> = wanted_values()
        .iter()
        .filter_map(|line| line.split_once('='))
        .map(|(key, _)| key.to_string())
        .collect();
    keys.join(",")
}

/// Checks the output of [`COMPARE_SCRIPT`]: every wanted value, no line of systemd about the installed
/// units, and the line about the unknown key of the probe, without which no line would show nothing.
pub fn compared(output: &str) -> Result<(), String> {
    let mut wrong: Vec<String> = wanted_values()
        .into_iter()
        .filter(|want| !output.lines().any(|line| line == want))
        .map(|want| format!("systemd does not show {want}"))
        .collect();
    wrong.extend(
        output
            .lines()
            .filter(|line| line.starts_with("/etc/systemd/system/seawall-fetch."))
            .map(|line| format!("systemd says: {line}")),
    );
    let control = "/run/systemd/system/seawall-fetch.service.d/probe.conf:";
    if !output.lines().any(|line| line.starts_with(control)) {
        wrong.push("the journal does not name the unknown key of the probe".to_string());
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!("{}, in:\n{output}", wrong.join("; ")))
    }
}

/// The commands of the guide for a machine without internet access: its one block that names a copied file.
pub fn offline_commands() -> Result<String, String> {
    let mut found = Vec::new();
    let mut lines = GUIDE.lines();
    while let Some(line) = lines.next() {
        if line.trim() != "```sh" {
            continue;
        }
        let block: Vec<&str> = lines
            .by_ref()
            .take_while(|line| line.trim() != "```")
            .collect();
        if block.iter().any(|line| line.contains("--from-file")) {
            found.push(block.join("\n"));
        }
    }
    match <[String; 1]>::try_from(found) {
        Ok([block]) => Ok(block),
        Err(found) => Err(format!(
            "docs/install.md has {} blocks with --from-file, not 1",
            found.len()
        )),
    }
}

/// Checks a `meta.json`: it has data of exactly these releases. Gives the fetch time of each.
pub fn fetch_times(meta: &str, releases: &[&str]) -> Result<Vec<String>, String> {
    let value: Value =
        serde_json::from_str(meta).map_err(|e| format!("meta.json is no JSON: {e}: {meta}"))?;
    let found = value["releases"]
        .as_object()
        .ok_or_else(|| format!("meta.json has no releases: {meta}"))?;
    let mut names: Vec<&str> = found.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names != releases {
        return Err(format!("the data has {names:?}, not {releases:?}"));
    }
    found
        .values()
        .map(|release| {
            let entries = release["entries"].as_u64().unwrap_or_default();
            match release["fetch_time"].as_str() {
                Some(time) if entries > 0 => Ok(time.to_string()),
                _ => Err(format!("a release has no entries or no time: {meta}")),
            }
        })
        .collect()
}

/// A 32-bit program for the kernel of an `x86_64` machine, which only calls `exit(42)` through `int 0x80`:
/// the header of the file, one segment and three instructions.
pub fn ia32_program() -> Vec<u8> {
    const BASE: u32 = 0x0804_8000;
    let code = [
        0xb8, 1, 0, 0, 0, // mov eax, 1
        0xbb, 42, 0, 0, 0, // mov ebx, 42
        0xcd, 0x80, // int 0x80
    ];
    let size = 52 + 32 + code.len() as u32;
    let mut file = b"\x7fELF\x01\x01\x01".to_vec();
    file.resize(16, 0);
    let half = |file: &mut Vec<u8>, values: &[u16]| {
        file.extend(values.iter().flat_map(|value| value.to_le_bytes()));
    };
    let word = |file: &mut Vec<u8>, values: &[u32]| {
        file.extend(values.iter().flat_map(|value| value.to_le_bytes()));
    };
    // An executable for the 386, version 1, that starts after the headers.
    half(&mut file, &[2, 3]);
    word(&mut file, &[1, BASE + 84, 52, 0, 0]);
    half(&mut file, &[52, 32, 1, 0, 0, 0]);
    // One segment: the whole file, readable and executable.
    word(&mut file, &[1, 0, BASE, BASE, size, size, 5, 0x1000]);
    file.extend(code);
    file
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The case on the range.

    use std::path::PathBuf;
    use std::process::Command;
    use std::time::Instant;

    use tokio::task::JoinSet;
    use tokio::time::sleep;

    use super::*;
    use crate::agent::Agent;
    use crate::linux::admin_socket;
    use crate::tools::{Ctx, Outcome, Role};
    use crate::way_in::linux::Machine;
    use crate::with_put_back;
    use xtask::programs::run_program;

    /// The folder of the case on the machine.
    const FOLDER: &str = "/var/lib/seawall-range-feed";
    const POLL: Duration = Duration::from_secs(3);
    /// The files of `packaging/` that the case installs.
    const PACKAGED: [&str; 7] = [
        "sysusers.conf",
        "config.toml",
        "approvers",
        "approvers-revoked",
        "seawall-gatewayd.service",
        "seawall-fetch.service",
        "seawall-fetch.timer",
    ];
    const DEBIAN: [&str; 2] = ["debian-12", "debian-13"];
    const ALL: [&str; 6] = [
        "debian-12",
        "debian-13",
        "ubuntu-20.04",
        "ubuntu-22.04",
        "ubuntu-24.04",
        "ubuntu-26.04",
    ];

    /// `feed-service`: on the clean machine of each chosen distribution, all at the same time. At its end,
    /// also after a failure, it removes what it made. `beside` says that another case runs at the same time.
    pub async fn feed_service(ctx: &Ctx, beside: bool) -> Result<Outcome, String> {
        let files = files(ctx)?;
        let mut set = JoinSet::new();
        for machine in ctx.of(&[Role::Clean]) {
            let on = On {
                machine: Machine::new(ctx, &machine.name)?,
                socket: admin_socket(&ctx.run, &machine.name)?,
                name: machine.name.clone(),
                start: Instant::now(),
                beside,
            };
            let files = files.clone();
            set.spawn(async move { on.whole(files).await });
        }
        // Every machine is put back, also when another one fails.
        let results = set.join_all().await;
        results.into_iter().collect::<Result<Vec<()>, _>>()?;
        Ok(Outcome::Done)
    }

    /// The files that each machine gets.
    fn files(ctx: &Ctx) -> Result<Vec<(String, Vec<u8>)>, String> {
        let read = |path: PathBuf| {
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let fixtures = ctx.places.tree.join("crates/advisories/tests/fixtures");
        let archive = ctx.path("osv-all.tar.xz");
        let mut tar = Command::new("tar");
        tar.arg("-C").arg(&fixtures).arg("-cJf").arg(&archive);
        run_program(tar.arg("osv"), "tar of the Ubuntu feed")?;
        let bins = ctx.bins()?;
        let mut files = vec![
            ("seawall-fetch".to_string(), read(bins.fetch())?),
            ("seawall-gatewayd".to_string(), read(bins.static_gateway())?),
            (
                "json".to_string(),
                read(fixtures.join("debian-tracker.json"))?,
            ),
            ("osv-all.tar.xz".to_string(), read(archive)?),
            ("server.py".to_string(), SERVER_PROGRAM.into()),
            ("probe.py".to_string(), PROBE_PROGRAM.into()),
            ("ia32".to_string(), ia32_program()),
        ];
        for name in PACKAGED {
            let path = ctx.places.tree.join("packaging").join(name);
            files.push((name.to_string(), read(path)?));
        }
        Ok(files)
    }

    /// One machine of the case.
    struct On {
        name: String,
        socket: PathBuf,
        machine: Machine,
        start: Instant,
        beside: bool,
    }

    impl On {
        async fn whole(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
            // An earlier run can have left something.
            self.machine.script(BACK_SCRIPT, &[]).await?;
            let result = self
                .parts(files)
                .await
                .map_err(|e| format!("{}: {e}", self.name));
            let back = self.machine.script(BACK_SCRIPT, &[]).await.map(drop);
            with_put_back(result, back)?;
            self.say(&format!("took {} seconds", self.start.elapsed().as_secs()));
            Ok(())
        }

        /// Prints each line with the name of the machine, because the machines run at the same time.
        fn say(&self, text: &str) {
            for line in text.lines() {
                println!("range-test: feed-service: {}: {line}", self.name);
            }
        }

        async fn script(&self, what: &str, script: &str, words: &[&str]) -> Result<String, String> {
            self.machine
                .script(script, words)
                .await
                .map_err(|e| format!("{what}: {e}"))
        }

        async fn send(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
            let make = "install -d -o root -g root -m 0755 \"$1\"";
            self.script("the folder", make, &[FOLDER]).await?;
            let mut agent = Agent::connect(&self.socket, &self.name).await?;
            for (name, bytes) in files {
                agent
                    .write_file(&format!("{FOLDER}/{name}"), &bytes)
                    .await?;
            }
            // The socket serves one client at a time, and each script connects on its own.
            drop(agent);
            let modes = "chmod 0644 \"$1\"/* && chmod 0755 \"$1/ia32\"";
            self.script("the modes", modes, &[FOLDER]).await.map(drop)
        }

        async fn parts(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
            let since = self.script("the time", "date +%s", &[]).await?;
            let since = since.trim();
            self.send(files).await?;

            let installed = self
                .script("the install", INSTALL_SCRIPT, &[FOLDER])
                .await?;
            self.say(&installed);
            let folder = "/var/lib/seawall/advisories seawall-gw seawall-operators 750";
            if installed.lines().last() != Some(folder) {
                return Err(format!(
                    "the kept copy has no folder {folder:?}: {installed}"
                ));
            }

            let first = self
                .script("the first run", SERVER_SCRIPT, &[FOLDER])
                .await?;
            self.say(&first);
            let (folder, meta) = first.split_once('\n').unwrap_or_default();
            if folder != "/var/lib/seawall-feed seawall-feed seawall-feed 750" {
                return Err(format!("the feed folder is {folder:?}"));
            }
            fetch_times(meta, &DEBIAN)?;

            let kept = self.script("the kept copy", KEPT_SCRIPT, &[]).await?;
            self.say(&kept);
            for release in DEBIAN {
                let copy = format!("/var/lib/seawall/advisories/{release}.meta.json seawall-gw");
                let target = format!("\"target\":\"{release}\"");
                if !kept.lines().any(|line| line == copy)
                    || !kept.lines().any(|line| line.contains(&target))
                {
                    return Err(format!("no import or no kept copy of {release}: {kept}"));
                }
            }

            let printed = self.script("the probe", PROBE_SCRIPT, &[FOLDER]).await?;
            self.say(&printed);
            if !rows(&printed)? {
                self.say("this kernel runs no 32-bit program, so only the comparison covers SystemCallArchitectures=");
            }
            let words = [since, &wanted_keys()];
            let shown = self
                .script("the comparison", COMPARE_SCRIPT, &words)
                .await?;
            self.say(&shown);
            compared(&shown)?;

            let failed = self
                .script("the failed run", FAILED_SCRIPT, &[FOLDER])
                .await?;
            self.say(&failed);

            let next = self.script("the timer", TIMER_SCRIPT, &[]).await?;
            self.say(&format!("the next run is in {} seconds", next.trim()));
            // A day and the random delay of an hour.
            if !next
                .trim()
                .parse()
                .is_ok_and(|next: i64| (0..=25 * 3600).contains(&next))
            {
                return Err(format!("the next run of the timer is in {next:?} seconds"));
            }

            let commands = offline_commands()?;
            let offline = self
                .script("the offline way", OFFLINE_SCRIPT, &[FOLDER, &commands])
                .await?;
            self.say(&offline);
            let (time, meta) = offline.split_once('\n').unwrap_or_default();
            if fetch_times(meta, &ALL)?
                .iter()
                .any(|fetched| fetched != time)
            {
                return Err(format!("a fetch time is not {time}, the time of its file"));
            }

            self.real_feeds().await
        }

        /// The first run of the guide with the real feeds, in the time of [`time_for_real_feeds`]. A public server
        /// decides how it ends, so its result is only printed.
        async fn real_feeds(&self) -> Result<(), String> {
            let before = self.start.elapsed();
            let Some(time) = time_for_real_feeds(before, self.beside) else {
                self.say(&format!(
                    "{} seconds are left, too few for the real feeds",
                    BUDGET.saturating_sub(before).as_secs()
                ));
                return Ok(());
            };
            let began = self
                .script("the real feeds", REAL_SCRIPT, &[FOLDER])
                .await?;
            let state = "systemctl show seawall-fetch.service -p ActiveState --value";
            loop {
                sleep(POLL).await;
                let state = self.script("the real feeds", state, &[]).await?;
                if state.trim() != "activating" {
                    break;
                }
                if self.start.elapsed() >= before + time {
                    self.say("the run with the real feeds takes too long, so the case stops it");
                    let stop = "systemctl stop seawall-fetch.service";
                    self.script("the real feeds", stop, &[]).await?;
                    break;
                }
            }
            let seen = self
                .script("the real feeds", SEEN_SCRIPT, &[began.trim()])
                .await?;
            self.say("the run with the real feeds:");
            self.say(&seen);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fault: a limit that is not there, or a probe that ends early, passes.
    #[test]
    fn a_wrong_or_missing_row_is_named() {
        let right: String = (1..)
            .zip(ROWS)
            .map(|(number, (_, word))| format!("{number} {word}\n"))
            .collect();
        assert_eq!(rows(&format!("ia32 yes\n{right}")), Ok(true));
        assert_eq!(rows(&format!("ia32 no\n{right}")), Ok(false));
        let error = rows(&format!("ia32 yes\n{}", right.replace("11 no", "11 yes"))).unwrap_err();
        assert_eq!(error, "open an AF_UNIX socket: \"11 yes\", not \"11 no\"");
        let short = right.replace("32 yes\n", "");
        let error = rows(&format!("ia32 yes\n{short}")).unwrap_err();
        assert!(
            error.starts_with("ask the resolver: \"no line\""),
            "{error}"
        );
        assert!(rows(&format!("ia32 yes\n{right}33 no\n")).is_err());
        assert!(rows(&right).is_err());
    }

    /// The fault: a value that systemd does not show, or its line about an ignored key, passes.
    #[test]
    fn a_missing_value_and_a_line_of_systemd_are_named() {
        let control = "/run/systemd/system/seawall-fetch.service.d/probe.conf:2: Unknown key\n";
        let right = format!("{}\n{control}", wanted_values().join("\n"));
        assert_eq!(compared(&right), Ok(()));
        for value in [
            "MemoryMax=536870912",
            "CapabilityBoundingSet=",
            "ProtectClock=yes",
        ] {
            let without: String = right
                .lines()
                .filter(|line| *line != value)
                .map(|l| format!("{l}\n"))
                .collect();
            assert!(compared(&without).unwrap_err().contains(value), "{value}");
        }
        let ignored = "/etc/systemd/system/seawall-fetch.service:50: Failed to parse\n";
        assert!(compared(&format!("{right}{ignored}")).is_err());
        assert!(compared(&right.replace(control, "")).is_err());
    }

    /// Fault: the case beside it makes this one slow, and the run with the real feeds is left out with only a
    /// line in the log.
    #[test]
    fn the_real_feeds_run_beside_another_case() {
        let time = |before, beside| {
            let time = time_for_real_feeds(Duration::from_secs(before), beside);
            time.map(|time| time.as_secs())
        };
        for (before, alone, beside) in [
            (60, Some(300), Some(300)),
            (270, Some(90), Some(90)),
            (271, None, Some(90)),
            (1000, None, Some(90)),
        ] {
            assert_eq!(time(before, false), alone, "{before}");
            assert_eq!(time(before, true), beside, "{before}");
        }
    }

    /// Without it, the case would only find out on the range.
    #[test]
    fn the_offline_commands_are_found() {
        let commands = offline_commands().unwrap();
        assert!(
            commands
                .trim_start()
                .starts_with("sudo install -d -o seawall-feed")
        );
        assert!(commands.ends_with("--from-file ubuntu-26.04=/srv/seawall-feeds/osv-all.tar.xz'"));
    }
}
