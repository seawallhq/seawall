//! The case `setup`: the setup program of crates/setup and the commands that it prints leave the same
//! server, for each choice of its parts, and their UNDO takes it back. The tests of crates/setup compare
//! the two with stand-ins, so what is new here is the real `useradd`, systemd and helper. The scripts
//! that run on a machine are in `setup/`. The comparison is portable, with unit tests. The case is
//! Linux only, as the range is.

use protocol::tables::{PART_STATES, PARTS as ALL_PARTS};
use setup::parts::PARTS;

pub const SAVE_SCRIPT: &str = include_str!("setup/save.sh");
/// Runs one of the next three scripts, and ends it before the agent stops waiting.
pub const LIMIT_SCRIPT: &str = include_str!("setup/limit.sh");
pub const SETTLE_SCRIPT: &str = include_str!("setup/settle.sh");
pub const FWUPD_SCRIPT: &str = include_str!("setup/fwupd.sh");
pub const SNAPD_SCRIPT: &str = include_str!("setup/snapd.sh");
pub const CLEAN_SCRIPT: &str = include_str!("setup/clean.sh");
pub const RESTORE_SCRIPT: &str = include_str!("setup/restore.sh");
/// The state of a machine, one line for each thing.
pub const STATE_SCRIPT: &str = include_str!("setup/state.py");
/// The state with one changed file mode below `/etc`.
pub const CONTROL_SCRIPT: &str = include_str!("setup/control.sh");
/// The person at the terminal.
pub const DRIVE_SCRIPT: &str = include_str!("setup/drive.py");

/// The source with the commands that `seawall uninstall` prints for each target.
const UNINSTALL: &str = include_str!("../../cli/src/commands/uninstall.rs");

/// The most lines of a difference in an error.
const SHOWN: usize = 12;

/// The commands of `TARGET_COMMANDS`. The program that prints them also removes the tool from the
/// machine that it runs on, so the case reads them from its source.
pub fn uninstall_commands() -> Result<Vec<String>, String> {
    let commands: Vec<String> = UNINSTALL
        .lines()
        .skip_while(|line| !line.starts_with("pub(crate) const TARGET_COMMANDS"))
        .skip(1)
        .take_while(|line| *line != "];")
        .map(|line| serde_json::from_str(line.trim().trim_end_matches(',')))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("a line of TARGET_COMMANDS is no plain text: {e}"))?;
    if commands.is_empty() {
        return Err("uninstall.rs has no TARGET_COMMANDS".to_string());
    }
    Ok(commands)
}

/// The end states: nothing, and the first part with each choice of the others. Each one has the places
/// of its parts in [`PARTS`].
pub fn end_states() -> Vec<Vec<usize>> {
    let others = PARTS.len() - 1;
    let mut states = vec![Vec::new()];
    for choice in 0..1usize << others {
        let chosen = (0..others).filter(|at| choice >> at & 1 == 1);
        states.push(std::iter::once(0).chain(chosen.map(|at| at + 1)).collect());
    }
    states
}

/// The parts as a word of `drive.py`.
pub fn word(parts: &[usize]) -> String {
    let words: Vec<String> = parts.iter().map(usize::to_string).collect();
    if words.is_empty() {
        "none".to_string()
    } else {
        words.join(",")
    }
}

/// What the fact `parts` prints with these parts installed.
pub fn parts_fact(parts: &[usize]) -> String {
    let there: Vec<&str> = parts.iter().map(|&at| PARTS[at].name).collect();
    let [installed, _, absent] = PART_STATES;
    ALL_PARTS
        .iter()
        .map(|(name, _)| {
            let state = if there.contains(name) {
                installed
            } else {
                absent
            };
            format!("{name} {state}\n")
        })
        .collect()
}

/// Fails with the first lines that only one of the two states has.
pub fn same(found: &str, right: &str, what: &str) -> Result<(), String> {
    if found == right {
        return Ok(());
    }
    let only = |a: &str, b: &str, sign: char| -> Vec<String> {
        let b: std::collections::HashSet<&str> = b.lines().collect();
        a.lines()
            .filter(|line| !b.contains(line))
            .map(|line| format!("{sign} {line}"))
            .collect()
    };
    let mut lines = only(found, right, '+');
    lines.extend(only(right, found, '-'));
    let count = lines.len();
    lines.truncate(SHOWN);
    Err(format!(
        "{what}: {count} lines differ:\n{}",
        lines.join("\n")
    ))
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The case on the range.

    use std::path::PathBuf;
    use std::time::Instant;

    use protocol::setup_file::SetupFile;
    use setup::parts::{PARTS, Unit};
    use tokio::task::JoinSet;

    use super::{
        CLEAN_SCRIPT, CONTROL_SCRIPT, DRIVE_SCRIPT, FWUPD_SCRIPT, LIMIT_SCRIPT, RESTORE_SCRIPT,
        SAVE_SCRIPT, SETTLE_SCRIPT, SNAPD_SCRIPT, STATE_SCRIPT, end_states, parts_fact, same,
        uninstall_commands, word,
    };
    use crate::agent::Agent;
    use crate::fixes::linux::{Reader, planted};
    use crate::linux::{admin_socket, load_key};
    use crate::tools::{Ctx, Outcome};
    use crate::way_in::linux::Machine;
    use crate::{Account, with_put_back};

    /// The folder of the case on the machine, which only root can open.
    const FOLDER: &str = "/var/lib/seawall-range/setup";
    const SETUP_FILE: &str = "target.setup";
    const HELPER: &str = "/usr/local/sbin/seawall-helper";

    /// `setup`: on each planted machine of the chosen distributions, all at the same time. It saves the
    /// install, removes it with the commands of `seawall uninstall`, and compares the program with the
    /// commands that it prints. At its end, also after a failure, it puts the install back.
    pub async fn setup(ctx: &mut Ctx) -> Result<Outcome, String> {
        let program = std::fs::read(ctx.bins()?.setup())
            .map_err(|e| format!("cannot read the setup program: {e}"))?;
        let sums = ctx.places.tree.join("helper/SHA256SUMS");
        let sums =
            std::fs::read(&sums).map_err(|e| format!("cannot read {}: {e}", sums.display()))?;
        let key = load_key(&ctx.run, Account::Read)?;
        let key = key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("the read key: {e}"))?;
        let mut set = JoinSet::new();
        for (name, _) in planted(ctx) {
            let file = SetupFile::new(&name, &key)
                .ok_or_else(|| format!("no setup file for {name} and the read key"))?;
            let mut files = vec![
                ("seawall-setup".to_string(), program.clone()),
                ("SHA256SUMS".to_string(), sums.clone()),
                (SETUP_FILE.to_string(), file.text().into_bytes()),
                ("state.py".to_string(), STATE_SCRIPT.into()),
                ("drive.py".to_string(), DRIVE_SCRIPT.into()),
            ];
            let units = PARTS.iter().flat_map(|part| part.units);
            let units = units.flat_map(Unit::files);
            files.extend(units.map(|(name, text)| (name, text.into())));
            let on = On {
                machine: Machine::new(ctx, &name)?,
                socket: admin_socket(&ctx.run, &name)?,
                name,
            };
            set.spawn(async move { on.whole(files).await });
        }
        // Every machine gets its install back, also when another one fails.
        let results = set.join_all().await;
        results.into_iter().collect::<Result<Vec<()>, _>>()?;
        let reader = Reader::new(ctx)?;
        for (name, _) in planted(ctx) {
            reader.pending(&name).await?;
        }
        Ok(Outcome::Done)
    }

    /// One machine of the case.
    struct On {
        name: String,
        socket: PathBuf,
        machine: Machine,
    }

    impl On {
        async fn whole(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
            let start = Instant::now();
            // Every line of an error names the machine through its first one.
            let result = async {
                self.send(files).await?;
                self.machine.script(SAVE_SCRIPT, &[FOLDER]).await?;
                self.limited("the stop of snapd", SETTLE_SCRIPT).await?;
                self.start_fwupd().await?;
                self.compare().await
            }
            .await
            .map_err(|e| format!("{}: {e}", self.name));
            let restored = self.machine.script(RESTORE_SCRIPT, &[FOLDER]).await;
            // Before the folder with the names goes away. Its error comes last, so a fault of snapd skips
            // no other step.
            let snapd = self.limited("the start of snapd", SNAPD_SCRIPT).await;
            let put_back = async {
                restored?;
                self.machine.install_is_whole().await?;
                self.machine
                    .script("rm -rf \"$1\"", &[FOLDER])
                    .await
                    .map(drop)
            }
            .await;
            with_put_back(with_put_back(result, put_back), snapd.map(drop))?;
            println!(
                "range-test: setup: {} took {} seconds",
                self.name,
                start.elapsed().as_secs()
            );
            Ok(())
        }

        async fn send(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
            let make = "rm -rf \"$1\" && install -d -o root -g root -m 0700 \"$1\"";
            self.machine.script(make, &[FOLDER]).await?;
            let mut agent = Agent::connect(&self.socket, &self.name).await?;
            for (name, bytes) in files {
                agent
                    .write_file(&format!("{FOLDER}/{name}"), &bytes)
                    .await?;
            }
            // The socket serves one client at a time, and each script connects on its own.
            drop(agent);
            // The helper of the machine is the one of the tree, or SHA256SUMS refuses it.
            let place = "chmod 0700 \"$1/seawall-setup\" && \
                         cp \"$2\" \"$1/seawall-helper-$(uname -m)\"";
            self.machine.script(place, &[FOLDER, HELPER]).await?;
            Ok(())
        }

        async fn state(&self) -> Result<String, String> {
            let script = "exec python3 -I \"$1/state.py\"";
            self.machine.script(script, &[FOLDER]).await
        }

        async fn compare(&self) -> Result<(), String> {
            for command in uninstall_commands()? {
                let script = if command.starts_with("userdel ") {
                    // The end of a login of an earlier case can take 10 seconds.
                    format!(
                        "i=0; until {command}; do i=$((i + 1)); [ $i -le 20 ] || exit 1; sleep 1; done"
                    )
                } else {
                    command
                };
                self.machine.script(&script, &[]).await?;
            }
            self.machine.script(CLEAN_SCRIPT, &[]).await?;
            let empty = self.state().await?;
            // A start of fwupd in the middle of the case. Every later comparison with the first state then
            // fails when that start changes something.
            if self.start_fwupd().await? {
                println!(
                    "range-test: setup: {}: fwupd started after the first state",
                    self.name
                );
            }
            for parts in end_states() {
                let mut states = Vec::new();
                for way in ["program", "hand"] {
                    let what = format!("{way} {}", word(&parts));
                    let drive = "exec python3 -I \"$1/drive.py\" \"$2\" \"$1\" \"$3\" \"$4\"";
                    let words = [FOLDER, way, SETUP_FILE, &word(&parts)];
                    self.machine.script(drive, &words).await?;
                    let state = self.state().await?;
                    if parts.is_empty() {
                        same(&state, &empty, &format!("{what}, against before"))?;
                    } else {
                        self.reads(&parts)
                            .await
                            .map_err(|e| format!("{what}: {e}"))?;
                    }
                    states.push(state);
                    // The first part comes last.
                    for part in parts.iter().rev() {
                        let undo = format!("{FOLDER}/undo-{part}.sh");
                        self.machine
                            .script("exec /bin/sh -e \"$1\"", &[&undo])
                            .await?;
                    }
                    let after = self.state().await?;
                    same(&after, &empty, &format!("{what}, after its UNDO"))?;
                }
                let what = format!("parts {}, the program against by hand", word(&parts));
                same(&states[0], &states[1], &what)?;
            }
            self.control(&empty).await
        }

        /// Restarts fwupd. False on a machine without it.
        async fn start_fwupd(&self) -> Result<bool, String> {
            let printed = self.limited("the restart of fwupd", FWUPD_SCRIPT).await?;
            Ok(!printed.is_empty())
        }

        /// A script with the folder of the case, which never works on after the agent stopped waiting.
        async fn limited(&self, what: &str, script: &str) -> Result<String, String> {
            self.machine
                .script(LIMIT_SCRIPT, &[script, "sh", FOLDER])
                .await
                .map_err(|e| format!("{what} failed or took longer than 50 seconds: {e}"))
        }

        /// The comparison must see one changed file mode, and nothing else.
        async fn control(&self, empty: &str) -> Result<(), String> {
            let changed = self.machine.script(CONTROL_SCRIPT, &[FOLDER]).await?;
            let error = same(&changed, empty, "the control")
                .err()
                .unwrap_or_default();
            let lines: Vec<&str> = error.lines().skip(1).collect();
            match lines[..] {
                [now, before]
                    if now.starts_with("+ /etc/hosts ") && before.starts_with("- /etc/hosts ") =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "the comparison does not see the changed mode of /etc/hosts alone: {error:?}"
                )),
            }
        }

        /// The fact `parts` names the parts, and only the reads of these parts give an answer.
        async fn reads(&self, parts: &[usize]) -> Result<(), String> {
            let fact = self.machine.ask("seawall-read", "inspect parts").await?;
            let fact = String::from_utf8_lossy(&fact.stdout).into_owned();
            same(&fact, &parts_fact(parts), "the fact parts")?;
            for (at, part) in PARTS.iter().enumerate() {
                for words in part.calls {
                    let words = format!("inspect {}", words.join(" "));
                    let run = self.machine.ask("seawall-read", &words).await?;
                    let answers = run.exit == 0;
                    if answers != parts.contains(&at) || (!answers && !run.stdout.is_empty()) {
                        return Err(format!(
                            "{words} exited {} with {:?} and {:?}",
                            run.exit,
                            crate::tools::head(&run.stdout, 300),
                            crate::tools::head(&run.stderr, 300)
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_states_and_their_words() {
        let words: Vec<String> = end_states().iter().map(|parts| word(parts)).collect();
        let all = [
            "none", "0", "0,1", "0,2", "0,1,2", "0,3", "0,1,3", "0,2,3", "0,1,2,3",
        ];
        assert_eq!(words, all);
        assert_eq!(
            parts_fact(&[0, 2]),
            "checks installed\nread-files absent\nread-firewall installed\nread-as-root absent\n\
             fix-ssh absent\nfix-account absent\nfix-firewall absent\n"
        );
    }

    /// The fault: a read ends between the two bytes of a line end, and `undo-0.sh` keeps a carriage return.
    /// The stand-in of the program waits there, and inside a character of two bytes.
    #[test]
    fn a_read_that_ends_anywhere_changes_no_command() {
        use std::os::unix::fs::PermissionsExt;

        let program = r#"#!/bin/sh
stty -opost
printf 'Install? [no]: '
read -r word
printf '\r\n# UNDO\r\nif true; then echo caf\303'
sleep 1
printf '\251; fi\r'
sleep 1
printf '\n# END\r\nInstall? [no]: '
read -r word
"#;
        let folder = std::env::temp_dir().join(format!("range-test-drive-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("seawall-setup");
        std::fs::write(&path, program).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = std::process::Command::new("python3")
            .args(["-I", "-c", DRIVE_SCRIPT, "program"])
            .arg(&folder)
            .args(["a.setup", "none"])
            .output()
            .unwrap();
        let undo = std::fs::read_to_string(folder.join("undo-0.sh"));
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(run.status.success(), "{run:?}");
        assert_eq!(undo.unwrap(), "if true; then echo caf\u{e9}; fi\n");
    }

    /// Without them, the case would only find out on the range.
    #[test]
    fn the_uninstall_commands_are_found() {
        let commands = uninstall_commands().unwrap();
        assert!(commands.iter().any(|c| c == "userdel seawall-read"));
        assert!(commands.last().unwrap().starts_with("rm -rf /var/lib/"));
    }

    /// A state with one thing less must not pass, and the error names it.
    #[test]
    fn a_difference_is_named() {
        assert_eq!(same("a\nb\n", "a\nb\n", "x"), Ok(()));
        let error = same("a\n", "a\nb\n", "x").unwrap_err();
        assert!(
            error.contains("1 lines differ") && error.contains("- b"),
            "{error}"
        );
        assert!(same("a\nb\n", "a\n", "x").unwrap_err().contains("+ b"));
        // The same lines, one of them twice.
        assert!(same("a\na\n", "a\n", "x").is_err());
    }
}
