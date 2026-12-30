//! seawall-library: the build-time tool of the check library.
//!
//! `seawall-library plants <machine> [<variant>]` writes the plant script of one range machine
//! to standard output: a POSIX `sh` file that runs the actions of range/plants.toml for the
//! machine's role and distribution in range/machines.toml. A machine without a `role` is
//! refused. range/up.sh puts the script on the machine's seed and range/provision.sh runs it.
//! "Range formats" of docs/designs/check_library.md describes both files.
//!
//! `seawall-library advisories-fixture` writes a fixed set of advisory data for the range, from the
//! pins of the images in a machines file (`fixture.rs`).
//!
//! `seawall-library import-stig` writes the mapping of a DISA STIG to standard output, with every rule
//! `unreviewed`, from the XCCDF file that DISA publishes (`import_stig.rs`).
//!
//! `seawall-library record-sample` writes a synthetic record of a chosen size, to measure `seawall status`
//! (`record_sample.rs`).

mod fixture;
mod import_stig;
mod record_sample;

use std::fmt::Display;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use checks::Library;
use checks::plants::{Action, Password, Plants, Role, Verb};

const USAGE: &str = "usage: seawall-library plants <machine> [<variant>] | seawall-library advisories-fixture --machines <file> --out <folder> [--data-time <time>] [--empty] | seawall-library import-stig <xccdf file> --version <V1R6> --source-url <url> --source-sha256 <hex> | seawall-library record-sample --bytes <n> --out <folder>";

/// The options of every apt-get call: those of range/provision.sh, and --no-install-recommends.
/// Recommended packages would make a planted machine install two to four times as many packages,
/// and one of them, libnss-mdns, changes the name lookup of the machine.
const APT_GET: &str = "DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false";

fn main() -> ExitCode {
    // Not args(), which panics on an argument that is not UTF-8. No arguments give the usage.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect::<Option<_>>()
        .unwrap_or_default();
    let output = match args.as_slice() {
        [command, machine] if command == "plants" => plants(machine, None),
        [command, machine, variant] if command == "plants" => plants(machine, Some(variant)),
        [command, rest @ ..] if command == "advisories-fixture" => match fixture_options(rest) {
            // The command prints nothing.
            Some(options) => fixture::run(&options).map(|()| String::new()),
            None => return usage(),
        },
        [command, rest @ ..] if command == "import-stig" => match import_stig_options(rest) {
            Some(options) => import_stig::run(&options),
            None => return usage(),
        },
        [command, rest @ ..] if command == "record-sample" => match record_sample_options(rest) {
            Some(options) => record_sample::run(&options),
            None => return usage(),
        },
        _ => return usage(),
    };
    match output {
        Ok(text) => {
            // Not print!, which panics on a closed pipe.
            let mut out = std::io::stdout().lock();
            match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("seawall-library: standard output: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Err(reason) => {
            eprintln!("seawall-library: {reason}");
            ExitCode::from(1)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// The options of advisories-fixture, in any order and each at most once. `None` for wrong ones.
fn fixture_options(args: &[String]) -> Option<fixture::Options<'_>> {
    let (mut machines, mut out, mut data_time, mut empty) = (None, None, None, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--machines" => &mut machines,
            "--out" => &mut out,
            "--data-time" => &mut data_time,
            "--empty" if !empty => {
                empty = true;
                continue;
            }
            _ => return None,
        };
        let value = args.next().filter(|value| !value.starts_with("--"))?;
        if slot.replace(value.as_str()).is_some() {
            return None;
        }
    }
    Some(fixture::Options {
        machines: machines?,
        out: out?,
        data_time,
        empty,
    })
}

/// The arguments of import-stig: the file, then the three options in any order, each once. `None`
/// for wrong ones.
fn import_stig_options(args: &[String]) -> Option<import_stig::Options<'_>> {
    let (file, options) = args.split_first()?;
    let (mut version, mut source_url, mut source_sha256) = (None, None, None);
    let mut args = options.iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--version" => &mut version,
            "--source-url" => &mut source_url,
            "--source-sha256" => &mut source_sha256,
            _ => return None,
        };
        let value = args.next().filter(|value| !value.starts_with("--"))?;
        if slot.replace(value.as_str()).is_some() {
            return None;
        }
    }
    Some(import_stig::Options {
        file: Some(file.as_str()).filter(|file| !file.starts_with("--"))?,
        version: version?,
        source_url: source_url?,
        source_sha256: source_sha256?,
    })
}

/// The options of record-sample, in any order and each once. `None` for wrong ones.
fn record_sample_options(args: &[String]) -> Option<record_sample::Options<'_>> {
    let (mut bytes, mut out) = (None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--bytes" => &mut bytes,
            "--out" => &mut out,
            _ => return None,
        };
        let value = args.next().filter(|value| !value.starts_with("--"))?;
        if slot.replace(value.as_str()).is_some() {
            return None;
        }
    }
    Some(record_sample::Options {
        bytes: bytes?,
        out: out?,
    })
}

/// Makes the folder `out` and fills it. After an error of `fill`, the folder is gone again. `what`
/// names the content in the reason.
fn fill_new_folder<T, E: Display>(
    out: &Path,
    what: &str,
    fill: impl FnOnce() -> Result<T, E>,
) -> Result<T, String> {
    // It refuses every path that exists, so only the folder of this run is ever removed below.
    std::fs::create_dir(out).map_err(|e| format!("the folder --out: {e}"))?;
    fill().map_err(|error| match std::fs::remove_dir_all(out) {
        Ok(()) => format!("writing {what}: {error}"),
        Err(why) => format!("writing {what}: {error}. The unfinished folder stays: {why}"),
    })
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
    let role = entry
        .get("role")
        .ok_or_else(|| format!("{file}: {machine}: no role"))?
        .as_str()
        .and_then(Role::from_name)
        .ok_or_else(|| format!("{file}: {machine}: role is not default, clean or planted"))?;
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
    let mut selected = plants
        .selected(role, &distribution, variant)
        .map_err(|e| format!("{machine}: {e}"))?;
    // A plant with no action on the role has no part in the script.
    selected.retain(|(_, actions)| !actions.is_empty());
    let mut script = format!(
        "#!/bin/sh\n\
         # The plants of the range machine {machine}: role {}, distribution {distribution}, variant {}.\n\
         # seawall-library plants wrote this file from range/plants.toml.\n\
         # Every value is literal, also one with a dollar sign.\n\
         # shellcheck disable=SC2016\n\
         set -eu\n",
        role.name(),
        variant.unwrap_or("none"),
    );
    if !selected.is_empty() {
        // Missing folders get mode 0755.
        script.push_str("umask 022\n");
    }
    let mut actions = selected.iter().flat_map(|(_, actions)| *actions);
    if actions.any(|a| matches!(a, Action::SecondDisk { .. })) {
        script.push_str(SECOND_DISK);
    }
    for (plant, actions) in selected {
        script.push_str(&format!("\n# {}\n", plant.check()));
        for action in actions {
            script.push_str(&commands(action, role));
        }
    }
    Ok(script)
}

/// One word for the shell: single-quoted, with each quote written as `'\''`.
fn q(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The shell functions of the action `second_disk`. They stand once in a script, because several
/// plants have the action.
const SECOND_DISK: &str = r#"
fstab_line() {
  # $1: a line for /etc/fstab.
  if [ -n "$(tail -c 1 /etc/fstab)" ]; then echo >>/etc/fstab; fi
  printf '%s\n' "$1" >>/etc/fstab
}

second_disk() {
  # Copies the folder $1 to the second disk of the machine, and mounts the copy at the folder with the
  # options $2. The disk has one ext4 file system with a folder for each mount. Only a line of /etc/fstab
  # says whether the folder is done: a mount of the image, such as a tmpfs at /tmp, has none, so the copy
  # goes over it.
  disk=/dev/disk/by-id/virtio-seawall-disk2
  store=/mnt/seawall-disk2
  copy=$store/$(printf '%s' "${1#/}" | tr / _)
  line="$copy $1 none $2 0 0"
  found=$(awk -v folder="$1" '$1 !~ /^#/ && $2 == folder' /etc/fstab)
  if [ "$found" = "$line" ]; then return 0; fi
  if [ -n "$found" ]; then
    echo "second_disk: /etc/fstab has another line for $1" >&2
    exit 1
  fi
  if ! mountpoint -q "$store"; then
    if [ ! -e "$disk" ]; then
      echo "second_disk: the machine has no disk $disk" >&2
      exit 1
    fi
    # blkid exits 2 when it finds nothing on the disk. A disk that holds something is never formatted.
    empty=0
    blkid -p "$disk" >/dev/null || empty=$?
    if [ "$empty" = 2 ]; then mkfs.ext4 -q "$disk"; fi
    mkdir -p "$store"
    fstab_line "$disk $store ext4 defaults 0 0"
    systemctl daemon-reload
    mount "$store"
  fi
  # Only /var/log/audit is missing on an image.
  if [ ! -d "$1" ]; then mkdir -m 0700 "$1"; fi
  # A file that a program writes during the copy, or between the copy and the mount, can be lost. So the
  # programs that write to /var all the time stop. The stop of a socket also stops its service, so the
  # list is complete before the first stop.
  active=
  case $1 in
    /var | /var/log)
      journalctl --relinquish-var
      for unit in syslog.socket rsyslog.service snapd.socket snapd.service; do
        if systemctl is-active --quiet "$unit"; then active="$active $unit"; fi
      done
      ;;
  esac
  for unit in $active; do systemctl stop "$unit"; done
  # cp fails when a file goes away during the copy.
  tries=1
  until rm -rf "$copy" && mkdir "$copy" && cp -ax "$1/." "$copy/"; do
    if [ "$tries" -ge 3 ]; then
      echo "second_disk: $1 cannot be copied" >&2
      exit 1
    fi
    tries=$((tries + 1))
  done
  fstab_line "$line"
  systemctl daemon-reload
  mount "$1"
  for unit in $active; do systemctl start "$unit"; done
  case $1 in
    /var | /var/log) journalctl --flush ;;
  esac
}
"#;

/// The commands of one action, each line ending in a line feed. Only a planted machine holds an
/// installed package, so that a clean machine shows no held package to a later check.
fn commands(action: &Action, role: Role) -> String {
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
            // The empty file has its final owner and mode before the content goes in.
            format!(
                "mkdir -p {}\ninstall -o {} -g {} -m {} /dev/null {}\nprintf '%s' {} >{}\n",
                q(parent),
                q(owner),
                q(group),
                q(mode),
                q(path),
                q(content),
                q(path),
            )
        }
        Action::AppendLine { path, line } => {
            // A last line without a line feed gets one first. `$(...)` drops a line feed, so the
            // test is true only for another last byte.
            let file = q(path);
            format!(
                "if [ -s {file} ] && [ -n \"$(tail -c 1 {file})\" ]; then printf '\\n' >>{file}; fi\n\
                 printf '%s\\n' {} >>{file}\n",
                q(line)
            )
        }
        Action::Chmod { path, mode } => format!("chmod {} {}\n", q(mode), q(path)),
        Action::SetField {
            path,
            name,
            field,
            value,
        } => {
            // cat writes into the file that is there, so its owner and mode stay. awk exits 1 for a
            // name with no entry, which ends the script before the file changes.
            let file = q(path);
            format!(
                "entries=$(mktemp)\n\
                 awk -F: -v OFS=: -v name={} -v field={field} -v value={} \
                 '$1 == name {{ $field = value; found = 1 }} {{ print }} END {{ exit !found }}' \
                 {file} >\"$entries\"\n\
                 cat \"$entries\" >{file}\n\
                 rm -f \"$entries\"\n",
                q(name),
                q(value),
            )
        }
        Action::Groupadd { name } => format!("groupadd -- {}\n", q(name)),
        Action::Remove { path } => format!("rm -f -- {}\n", q(path)),
        Action::Sysctl { key, value } => {
            // sysctl of Ubuntu 22.04 exits 0 for a value that the kernel refuses, so the script
            // reads the key again. The kernel prints a tab between two numbers.
            let (key, value) = (q(key), q(value));
            format!(
                "sysctl -q -w {key}={value}\n\
                 [ \"$(sysctl -n {key} | tr -s '\\t ' ' ')\" = {value} ] || {{ echo \"the kernel did not take\" {key}={value} >&2; exit 1; }}\n"
            )
        }
        Action::Modprobe { module } => format!("modprobe -- {}\n", q(module)),
        Action::Systemctl { verb, unit } => {
            let command = match verb {
                Verb::EnableNow => "enable --now",
                Verb::Disable => "disable",
                Verb::DisableNow => "disable --now",
                Verb::TryReloadOrRestart => "try-reload-or-restart",
                Verb::MaskNow => "mask --now",
                Verb::Unmask => "unmask",
            };
            format!(
                "systemctl daemon-reload\nsystemctl {command} -- {}\n",
                q(unit)
            )
        }
        Action::SecondDisk { folder, options } => {
            let options: String = options.iter().map(|o| format!(",{o}")).collect();
            format!(
                "second_disk {} {}\n",
                q(folder),
                q(&format!("bind{options}"))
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
        Action::InstallPackage { name, version } => {
            let mut out = format!("{APT_GET} install {}\n", q(&format!("{name}={version}")));
            if role == Role::Planted {
                out.push_str(&format!("apt-mark hold {}\n", q(name)));
            }
            out
        }
        Action::RemovePackage { name } => format!("{APT_GET} purge {}\n", q(name)),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    /// A fresh temporary folder, removed when dropped.
    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str) -> Temp {
            let dir = std::env::temp_dir().join(format!(
                "seawall-library-unit-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Temp(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_string()
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Whether the commands of the action, run as a plant script does, end well.
    fn ends_well(action: &Action) -> bool {
        let script = format!("set -eu\numask 022\n{}", commands(action, Role::Planted));
        let status = Command::new("sh").args(["-c", &script]).status().unwrap();
        status.success()
    }

    /// Runs the commands of the action, which must end well.
    fn run(action: &Action) {
        assert!(ends_well(action), "{action:?}");
    }

    fn mode(path: &str) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn id(flag: &str) -> String {
        let out = Command::new("id").arg(flag).output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    #[test]
    fn the_commands_of_units_and_packages() {
        let unit = |verb| {
            let action = Action::Systemctl {
                verb,
                unit: "a.target".to_string(),
            };
            commands(&action, Role::Clean)
        };
        for (verb, command) in [
            (Verb::EnableNow, "enable --now"),
            (Verb::Disable, "disable"),
            (Verb::DisableNow, "disable --now"),
            (Verb::TryReloadOrRestart, "try-reload-or-restart"),
            (Verb::MaskNow, "mask --now"),
            (Verb::Unmask, "unmask"),
        ] {
            assert_eq!(
                unit(verb),
                format!("systemctl daemon-reload\nsystemctl {command} -- 'a.target'\n")
            );
        }
        let install = Action::InstallPackage {
            name: "ftp".to_string(),
            version: "1.0-1".to_string(),
        };
        let line = format!("{APT_GET} install 'ftp=1.0-1'\n");
        assert_eq!(commands(&install, Role::Clean), line);
        assert_eq!(
            commands(&install, Role::Planted),
            format!("{line}apt-mark hold 'ftp'\n")
        );
        let remove = Action::RemovePackage {
            name: "ftp".to_string(),
        };
        for role in [Role::Clean, Role::Planted] {
            assert_eq!(commands(&remove, role), format!("{APT_GET} purge 'ftp'\n"));
        }
        assert!(APT_GET.contains(" --no-install-recommends "));
    }

    #[test]
    fn append_line_starts_a_new_line() {
        let dir = Temp::new("append");
        for (name, before, after) in [
            ("ended", Some("a\n"), "a\nit's x\n"),
            ("not-ended", Some("a"), "a\nit's x\n"),
            ("empty", Some(""), "it's x\n"),
            ("missing", None, "it's x\n"),
        ] {
            let path = dir.path(name);
            if let Some(text) = before {
                std::fs::write(&path, text).unwrap();
            }
            run(&Action::AppendLine {
                path: path.clone(),
                line: "it's x".to_string(),
            });
            assert_eq!(std::fs::read_to_string(&path).unwrap(), after, "{name}");
        }
    }

    #[test]
    fn write_file_sets_the_mode_before_the_content() {
        let dir = Temp::new("write");
        let path = dir.path("new/folder/file");
        let action = Action::WriteFile {
            path: path.clone(),
            content: "it's\n%s\n".to_string(),
            mode: "0600".to_string(),
            owner: id("-un"),
            group: id("-gn"),
        };
        let mode = || mode(&path);
        run(&action);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "it's\n%s\n");
        assert_eq!(mode(), 0o600);
        // An existing file gets the mode and the content too.
        std::fs::write(&path, "a longer text than the new one\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        run(&action);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "it's\n%s\n");
        assert_eq!(mode(), 0o600);
        let text = commands(&action, Role::Planted);
        assert!(text.find("install ").unwrap() < text.find("printf ").unwrap());
    }

    #[test]
    fn chmod_sets_the_mode() {
        let dir = Temp::new("chmod");
        let path = dir.path("a folder");
        let action = Action::Chmod {
            path: path.clone(),
            mode: "0777".to_string(),
        };
        assert!(!ends_well(&action), "the path is absent");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        for _ in 0..2 {
            run(&action);
            assert_eq!(mode(&path), 0o777);
        }
    }

    #[test]
    fn remove_takes_a_file_away_once_or_twice() {
        let dir = Temp::new("remove");
        let path = dir.path("it's a file");
        std::fs::write(&path, "a\n").unwrap();
        let action = Action::Remove { path: path.clone() };
        for _ in 0..2 {
            run(&action);
            assert!(!Path::new(&path).exists());
        }
    }

    #[test]
    fn set_field_changes_one_field_of_each_entry_of_the_name() {
        use std::os::unix::fs::MetadataExt;
        let dir = Temp::new("set-field");
        let path = dir.path("shadow");
        let before = "root:*:1:0:99999:7:::\ntwin:!:1::::::\nroot2:*:1::::::\ntwin:x:2:0:9:7:::\n";
        std::fs::write(&path, before).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let file = || {
            let meta = std::fs::metadata(&path).unwrap();
            (meta.ino(), meta.uid(), meta.gid(), meta.mode())
        };
        let identity = file();
        let set = |name: &str, field: usize, value: &str| Action::SetField {
            path: path.clone(),
            name: name.to_string(),
            field,
            value: value.to_string(),
        };
        // The second run of each action changes nothing.
        for (action, after) in [
            (
                set("root", 2, "it's & a $1 text"),
                "root:it's & a $1 text:1:0:99999:7:::\ntwin:!:1::::::\nroot2:*:1::::::\ntwin:x:2:0:9:7:::\n",
            ),
            (
                set("twin", 7, "30"),
                "root:it's & a $1 text:1:0:99999:7:::\ntwin:!:1::::30::\nroot2:*:1::::::\ntwin:x:2:0:9:7:30::\n",
            ),
            (
                set("root", 6, ""),
                "root:it's & a $1 text:1:0:99999::::\ntwin:!:1::::30::\nroot2:*:1::::::\ntwin:x:2:0:9:7:30::\n",
            ),
        ] {
            for _ in 0..2 {
                run(&action);
                assert_eq!(std::fs::read_to_string(&path).unwrap(), after);
                assert_eq!(file(), identity);
            }
        }
        // A name with no entry fails, and the file stays.
        let kept = std::fs::read_to_string(&path).unwrap();
        assert!(!ends_well(&set("nobody", 2, "x")));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), kept);
        assert_eq!(file(), identity);
        // So does a file that does not exist, and none is made.
        let action = Action::SetField {
            path: dir.path("gone"),
            name: "root".to_string(),
            field: 2,
            value: "x".to_string(),
        };
        assert!(!ends_well(&action));
        assert!(!Path::new(&dir.path("gone")).exists());
    }

    /// The commands of `sysctl` and `modprobe` with stand-in programs, which write down their words.
    /// The stand-in of `sysctl` keeps the value of the last write in a file and prints it as the
    /// kernel does, with a tab between two numbers.
    #[test]
    fn a_kernel_setting_or_module_that_does_not_hold_ends_the_script() {
        let dir = Temp::new("kernel");
        let stub = |name: &str, body: &str| {
            let path = dir.path(name);
            let words = "for word; do printf '<%s>' \"$word\"; done >>\"$DIR/words\"\n";
            std::fs::write(&path, format!("#!/bin/sh\n{words}{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        // Whether the script ends well, with the words that the programs got.
        let run = |action: &Action| {
            let _ = std::fs::remove_file(dir.path("words"));
            let script = format!("set -eu\n{}", commands(action, Role::Planted));
            let path = format!("{}:/usr/bin:/bin", dir.path(""));
            let status = Command::new("sh")
                .args(["-c", &script])
                .env("PATH", path)
                .env("DIR", &dir.0)
                .status()
                .unwrap();
            let words = std::fs::read_to_string(dir.path("words")).unwrap();
            (status.success(), words)
        };
        let set = Action::Sysctl {
            key: "kernel.printk".to_string(),
            value: "4 $x it's".to_string(),
        };
        let wrote = "<-q><-w><kernel.printk=4 $x it's>";
        let read = "<-n><kernel.printk>";
        let keep = "case $1 in -q) printf '%s\\n' \"${3#*=}\" >\"$DIR/value\";; *) tr ' ' '\\t' <\"$DIR/value\";; esac";
        stub("sysctl", keep);
        assert_eq!(run(&set), (true, format!("{wrote}{read}")));
        // The kernel refuses the value: sysctl fails, or says nothing and the old value stays.
        stub("sysctl", "exit 1");
        assert_eq!(run(&set), (false, wrote.to_string()));
        stub("sysctl", "[ \"$1\" = -q ] || echo 64");
        assert_eq!(run(&set), (false, format!("{wrote}{read}")));

        let load = Action::Modprobe {
            module: "usb-storage".to_string(),
        };
        stub("modprobe", "exit 0");
        assert_eq!(run(&load), (true, "<--><usb-storage>".to_string()));
        stub("modprobe", "exit 1");
        assert!(!run(&load).0);
    }

    /// The stand-in programs of `second_disk`. Each writes its name and words to `calls`, and fails when
    /// `fails` names it. `active` has the units that run, `mounted` the mounts, and `format` the exit
    /// code of `blkid`. A copy or a mount also writes down the units that run.
    const DISK_STUBS: [(&str, &str); 7] = [
        ("mountpoint", "grep -qxF \"$2\" \"$DIR/mounted\""),
        ("blkid", "exit \"$(cat \"$DIR/format\")\""),
        ("mkfs.ext4", "echo 0 >\"$DIR/format\""),
        ("journalctl", ":"),
        (
            "systemctl",
            "case $1 in
              is-active) grep -qxF \"$3\" \"$DIR/active\" ;;
              stop) grep -v \"^${2%.*}\\.\" \"$DIR/active\" >\"$DIR/left\" || :; mv \"$DIR/left\" \"$DIR/active\" ;;
              start) echo \"$2\" >>\"$DIR/active\" ;;
            esac",
        ),
        (
            "mount",
            "echo \"running: $(tr '\\n' ' ' <\"$DIR/active\")\" >>\"$DIR/calls\"; echo \"$1\" >>\"$DIR/mounted\"",
        ),
        // The first `lost` copies leave a file behind and fail, as when a file goes away.
        (
            "cp",
            "echo \"running: $(tr '\\n' ' ' <\"$DIR/active\")\" >>\"$DIR/calls\"
            lost=$(cat \"$DIR/lost\")
            if [ \"$lost\" -gt 0 ]; then echo $((lost - 1)) >\"$DIR/lost\"; echo x >\"$3/half\"; exit 1; fi
            PATH=/usr/bin:/bin exec cp \"$@\"",
        ),
    ];

    /// A machine with a second disk, in a folder of the test.
    struct DiskMachine(Temp);

    impl DiskMachine {
        fn new(name: &str) -> DiskMachine {
            let machine = DiskMachine(Temp::new(name));
            for folder in ["bin", "etc", "mnt", "dev/disk/by-id", "var/log", "home"] {
                std::fs::create_dir_all(machine.0.path(folder)).unwrap();
            }
            for (name, body) in DISK_STUBS {
                let path = machine.0.path(&format!("bin/{name}"));
                // A question gives no line.
                let call = "case \"$0 $1\" in *mountpoint* | *blkid* | *is-active) ;; *) echo \"${0##*/} $*\" >>\"$DIR/calls\" ;; esac";
                let fails = "if grep -qxF \"${0##*/}\" \"$DIR/fails\"; then exit 1; fi";
                std::fs::write(&path, format!("#!/bin/sh\n{call}\n{fails}\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            for (file, text) in [
                ("etc/fstab", "# a comment"),
                ("dev/disk/by-id/virtio-seawall-disk2", ""),
                ("var/log/syslog", "a line\n"),
                ("active", "syslog.socket\nrsyslog.service\ncron.service\n"),
                ("mounted", ""),
                ("fails", ""),
                ("format", "2\n"),
                ("lost", "0\n"),
            ] {
                machine.write(file, text);
            }
            machine
        }

        fn write(&self, file: &str, text: &str) {
            std::fs::write(self.0.path(file), text).unwrap();
        }

        /// The text of a file, with the folder of the test taken out.
        fn read(&self, file: &str) -> String {
            let text = std::fs::read_to_string(self.0.path(file)).unwrap_or_default();
            text.replace(self.0.0.to_str().unwrap(), "")
        }

        /// Runs the action. Gives whether it ends well, and the calls.
        fn run(&self, folder: &str, options: &[&str]) -> (bool, String) {
            let action = Action::SecondDisk {
                folder: folder.to_string(),
                options: options.iter().map(|o| o.to_string()).collect(),
            };
            let mut script = format!("{SECOND_DISK}{}", commands(&action, Role::Clean));
            for path in ["/etc/fstab", "/dev/disk", "/mnt", "/var", "/home"] {
                script = script.replace(path, &format!("@{path}"));
            }
            // The name of a copy comes from the path of the folder in the test.
            let script = script.replace('@', self.0.0.to_str().unwrap());
            let _ = std::fs::remove_file(self.0.path("calls"));
            let status = Command::new("sh")
                .args(["-c", &format!("set -eu\numask 022\n{script}")])
                .env("PATH", format!("{}:/usr/bin:/bin", self.0.path("bin")))
                .env("DIR", &self.0.0)
                .status()
                .unwrap();
            (status.success(), self.read("calls"))
        }

        /// The folder of the copy on the disk, without the folder of the test.
        fn copy(&self, folder: &str) -> String {
            let path = self.0.path(folder);
            format!("/mnt/seawall-disk2/{}", path[1..].replace('/', "_"))
        }

        fn copied(&self, folder: &str, file: &str) -> PathBuf {
            self.0.0.join(&self.copy(folder)[1..]).join(file)
        }
    }

    const STORE_LINE: &str =
        "# a comment\n/dev/disk/by-id/virtio-seawall-disk2 /mnt/seawall-disk2 ext4 defaults 0 0\n";

    #[test]
    fn second_disk_copies_while_no_writer_runs() {
        let machine = DiskMachine::new("disk-copy");
        std::fs::set_permissions(
            machine.0.path("var"),
            std::fs::Permissions::from_mode(0o1775),
        )
        .unwrap();
        let copy = machine.copy("var");
        let calls = format!(
            "mkfs.ext4 -q /dev/disk/by-id/virtio-seawall-disk2\n\
             systemctl daemon-reload\n\
             mount /mnt/seawall-disk2\n\
             running: syslog.socket rsyslog.service cron.service \n\
             journalctl --relinquish-var\n\
             systemctl stop syslog.socket\n\
             systemctl stop rsyslog.service\n\
             cp -ax /var/. {copy}/\n\
             running: cron.service \n\
             systemctl daemon-reload\n\
             mount /var\n\
             running: cron.service \n\
             systemctl start syslog.socket\n\
             systemctl start rsyslog.service\n\
             journalctl --flush\n"
        );
        assert_eq!(machine.run("/var", &["nodev", "nosuid"]), (true, calls));
        let fstab = format!("{STORE_LINE}{copy} /var none bind,nodev,nosuid 0 0\n");
        assert_eq!(machine.read("etc/fstab"), fstab);
        assert_eq!(
            std::fs::read_to_string(machine.copied("var", "log/syslog")).unwrap(),
            "a line\n"
        );
        assert_eq!(mode(machine.copied("var", "").to_str().unwrap()), 0o1775);

        // The same action again changes nothing, and one with other options ends the script.
        assert_eq!(
            machine.run("/var", &["nodev", "nosuid"]),
            (true, String::new())
        );
        assert_eq!(machine.run("/var", &["nodev"]), (false, String::new()));
        assert_eq!(machine.read("etc/fstab"), fstab);

        // The next folder uses the file system that is there. The image lacks this folder, and no writer
        // of the list writes to it.
        let audit = machine.copy("var/log/audit");
        let calls = format!(
            "cp -ax /var/log/audit/. {audit}/\n\
             running: cron.service syslog.socket rsyslog.service \n\
             systemctl daemon-reload\n\
             mount /var/log/audit\n\
             running: cron.service syslog.socket rsyslog.service \n"
        );
        assert_eq!(machine.run("/var/log/audit", &[]), (true, calls));
        assert_eq!(
            machine.read("etc/fstab"),
            format!("{fstab}{audit} /var/log/audit none bind 0 0\n")
        );
        assert_eq!(
            mode(machine.copied("var/log/audit", "").to_str().unwrap()),
            0o700
        );
    }

    #[test]
    fn second_disk_goes_over_a_mount_of_the_image() {
        let machine = DiskMachine::new("disk-stock");
        let home = machine.0.path("home");
        machine.write("mounted", &format!("{home}\n"));
        let (ends_well, calls) = machine.run("/home", &["nodev"]);
        assert!(ends_well && calls.contains("\nmount /home\n"), "{calls}");
    }

    #[test]
    fn second_disk_stops_at_the_first_fault() {
        // The disk is missing: nothing is written.
        let machine = DiskMachine::new("disk-missing");
        std::fs::remove_file(machine.0.path("dev/disk/by-id/virtio-seawall-disk2")).unwrap();
        assert_eq!(machine.run("/home", &[]), (false, String::new()));
        assert_eq!(machine.read("etc/fstab"), "# a comment");

        // The disk holds something: it is not formatted.
        let machine = DiskMachine::new("disk-full");
        machine.write("format", "0\n");
        let (ends_well, calls) = machine.run("/home", &[]);
        assert!(ends_well && !calls.contains("mkfs"), "{calls}");

        for program in ["mkfs.ext4", "mount"] {
            let machine = DiskMachine::new("disk-fails");
            machine.write("fails", &format!("{program}\n"));
            let (ends_well, calls) = machine.run("/home", &[]);
            assert!(!ends_well && !calls.contains("cp "), "{program}: {calls}");
        }

        // A copy that fails is made again, at most three times in all, and leaves no file behind.
        for (lost, copies) in [(2, 3), (3, 3)] {
            let machine = DiskMachine::new("disk-lost");
            machine.write("lost", &format!("{lost}\n"));
            let (ends_well, calls) = machine.run("/home", &[]);
            assert_eq!(ends_well, lost < copies);
            assert_eq!(calls.matches("cp -ax").count(), copies, "{calls}");
            assert_eq!(calls.contains("\nmount /home\n"), ends_well, "{calls}");
            assert_eq!(machine.read("etc/fstab").contains("/home"), ends_well);
            assert!(!ends_well || !machine.copied("home", "half").exists());
        }
    }

    /// Compared as text only: the command would add a group to the host of the test.
    #[test]
    fn groupadd_names_the_group() {
        let action = Action::Groupadd {
            name: "sugroup".to_string(),
        };
        assert_eq!(commands(&action, Role::Clean), "groupadd -- 'sugroup'\n");
    }
}
