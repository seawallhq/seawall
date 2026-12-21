//! seawall-library: the build-time tool of the check library.
//!
//! `seawall-library plants <machine> [<variant>]` writes the plant script of one range machine
//! to standard output: a POSIX `sh` file that runs the actions of range/plants.toml for the
//! machine's role and distribution in range/machines.toml. "Range formats" of
//! docs/designs/check_library.md describes both files.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use checks::Library;
use checks::plants::{Action, Password, Plants, Role, Verb};

const USAGE: &str = "usage: seawall-library plants <machine> [<variant>]";

/// The options of every apt-get call, as range/provision.sh gives them.
const APT_GET: &str = "DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (machine, variant) = match args.as_slice() {
        [command, machine] if command == "plants" => (machine, None),
        [command, machine, variant] if command == "plants" => (machine, Some(variant.as_str())),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match plants(machine, variant) {
        Ok(script) => {
            print!("{script}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("seawall-library: {reason}");
            ExitCode::from(1)
        }
    }
}

/// The root of the workspace, two folders above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A machine name: lower-case letters, digits and `-`, 1 to 63 characters.
fn valid_machine(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The role and the distribution of a machine of the machines file.
fn machine_of(text: &str, file: &str, machine: &str) -> Result<(Role, String), String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| format!("{file}: {e}"))?;
    let entry = table
        .get("machine")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .find(|m| m.get("name").and_then(toml::Value::as_str) == Some(machine))
        .ok_or_else(|| format!("{file}: no machine {machine}"))?;
    // role is the key of the widened grammar; until the range has it, planted gives the role.
    let role = match (entry.get("role"), entry.get("planted")) {
        (Some(role), _) => role
            .as_str()
            .and_then(Role::from_name)
            .ok_or_else(|| format!("{file}: {machine}: role is not default, clean or planted"))?,
        (None, Some(toml::Value::Boolean(true))) => Role::Planted,
        (None, Some(toml::Value::Boolean(false))) => Role::Clean,
        (None, Some(_)) => return Err(format!("{file}: {machine}: planted is not true or false")),
        (None, None) => return Err(format!("{file}: {machine}: neither role nor planted")),
    };
    let distribution = entry
        .get("distribution")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("{file}: {machine}: no distribution"))?;
    Ok((role, distribution.to_string()))
}

/// The plant script of a machine, built whole before it is printed.
fn plants(machine: &str, variant: Option<&str>) -> Result<String, String> {
    if !valid_machine(machine) {
        return Err(format!("{machine:?} is not a machine name"));
    }
    let machines = match std::env::var_os("SEAWALL_RANGE_MACHINES") {
        Some(path) => PathBuf::from(path),
        None => root().join("range/machines.toml"),
    };
    let (role, distribution) = machine_of(&read(&machines)?, "machines file", machine)?;
    let library = Library::built_in().map_err(|e| format!("the built-in library: {e}"))?;
    let plants = Plants::parse(&read(&root().join("range/plants.toml"))?, &library)
        .map_err(|e| format!("range/plants.toml: {e}"))?;
    let selected = plants
        .selected(role, &distribution, variant)
        .map_err(|e| format!("{machine}: {e}"))?;
    let mut script = format!(
        "#!/bin/sh\n\
         # The plants of the range machine {machine}: role {}, distribution {distribution}, variant {}.\n\
         # seawall-library plants wrote this file from range/plants.toml.\n\
         set -eu\n",
        role.name(),
        variant.unwrap_or("none"),
    );
    if !selected.is_empty() {
        // Missing folders get mode 0755.
        script.push_str("umask 022\n");
    }
    for (plant, actions) in selected {
        script.push_str(&format!("\n# {}\n", plant.check()));
        for action in actions {
            script.push_str(&commands(action));
        }
    }
    Ok(script)
}

/// One word for the shell: single-quoted, with each quote written as `'\''`.
fn q(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The commands of one action, each line ending in a line feed.
fn commands(action: &Action) -> String {
    match action {
        Action::WriteFile {
            path,
            content,
            mode,
            owner,
            group,
        } => {
            let parent = Path::new(path)
                .parent()
                .and_then(Path::to_str)
                .filter(|p| !p.is_empty())
                .unwrap_or("/");
            format!(
                "mkdir -p {}\nprintf '%s' {} >{}\nchown {} {}\nchmod {} {}\n",
                q(parent),
                q(content),
                q(path),
                q(&format!("{owner}:{group}")),
                q(path),
                q(mode),
                q(path),
            )
        }
        Action::AppendLine { path, line } => {
            format!("printf '%s\\n' {} >>{}\n", q(line), q(path))
        }
        Action::Systemctl { verb, unit } => {
            let command = match verb {
                Verb::EnableNow => "enable --now",
                Verb::TryReloadOrRestart => "try-reload-or-restart",
            };
            format!(
                "systemctl daemon-reload\nsystemctl {command} -- {}\n",
                q(unit)
            )
        }
        Action::Useradd {
            name,
            uid,
            shell,
            password,
        } => {
            let mut out = format!(
                "useradd --create-home --uid {} --shell {} {}\n",
                q(&uid.to_string()),
                q(shell),
                q(name)
            );
            match password {
                Password::Empty => out.push_str(&format!("passwd -d {}\n", q(name))),
            }
            out
        }
        Action::InstallPackage { name, version } => format!(
            "{APT_GET} install {}\napt-mark hold {}\n",
            q(&format!("{name}={version}")),
            q(name)
        ),
    }
}
