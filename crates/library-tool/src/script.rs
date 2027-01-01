//! The body of a plant script: the order of the commands, and the checks at the end.
//!
//! Each package call and each reload of a service takes seconds on a range machine, and a planted machine had
//! about 40 package calls and 30 reloads. So one call installs the packages of all plants, and a service is
//! reloaded once, after the last file that a plant writes for it. The checks at the end fail when a plant is not in
//! place: without them, a check of the library could look right for the wrong reason.

use std::collections::BTreeSet;

use checks::plants::{Action, Password, Plant, Role, Verb};

use crate::fixture::sha256;
use crate::{APT_GET, commands, q};

/// The packages that are not in the one call, but stay at the place of their plant:
///
/// - ypserv: its plant writes /etc/defaultdomain first. The package nis must be there before that file, or ypbind
///   starts with a domain.
/// - inetutils-telnetd: it can add an entry to /etc/inetd.conf. inetd must have had its first start before, because
///   its plant expects that no inetd runs on Debian 13 and Ubuntu 24.04.
/// - autofs: its first start wants nfs-client.target. In one call with nfs-common, that start comes before nfs-common
///   writes /etc/nfs.conf, which names /run/rpc_pipefs. On Debian 12 and Ubuntu 22.04, that folder then never gets
///   its mount, and nfs-idmapd.service and nfsdcld.service fail.
const OWN_CALL: [&str; 3] = ["ypserv", "inetutils-telnetd", "autofs"];

/// The folders whose files a package reads at its first start, also when another plant writes them. These files come
/// before the one call.
const READ_AT_FIRST_START: [(&str, &str); 1] = [("auditd", "/etc/audit/rules.d/")];

/// The shell functions of every script that has actions.
const CHECKS: &str = r#"
step() {
  # Marks the start of a step on the serial console, as step of range/provision.sh does.
  if [ -z "${SEAWALL_RANGE_CONSOLE:-}" ]; then return 0; fi
  uptime=0
  {
    read -r uptime _ </proc/uptime
    printf '\nseawall-range: step %s %s %s\n' "$1" "$(date +%s)" "${uptime%%.*}" >"$SEAWALL_RANGE_CONSOLE"
  } 2>/dev/null || true
}

lost=0
missing() {
  # The functions must_* check that a plant took effect. $1 is the check id of the plant in each of them. A plant
  # that is missing gives a line, and must_end then fails the script.
  echo "plants.sh: the plant $1 did not take effect: $2" >&2
  lost=1
}

must_end() {
  if [ "$lost" != 0 ]; then exit 1; fi
}

read_packages() {
  installed=$(dpkg-query -W -f='${Package}=${Version} ${Status}\n')
}

must_package() {
  # $2: <name>=<version>. $3: the state in the words of dpkg.
  case "
$installed
" in
    *"
$2 $3
"*) ;;
    *) missing "$1" "the package $2 is not '$3'" ;;
  esac
}

must_no_package() {
  case "
$installed" in
    *"
$2="*) missing "$1" "the package $2 is still there" ;;
  esac
}

must_mode() {
  # chmod keeps the setgid bit of a folder when the mode starts with 0.
  kept=$3
  case $3 in 0*) kept=2${3#0} ;; esac
  if [ -z "$(find -H "$2" -prune \( -perm "$3" -o -type d -perm "$kept" \) 2>/dev/null)" ]; then
    missing "$1" "the mode of $2 is not $3"
  fi
}

must_file() {
  # $3: the owner. $4: the group. $5: the SHA-256, or nothing when programs write to the file.
  if [ -z "$(find -H "$2" -prune -type f -user "$3" -group "$4" 2>/dev/null)" ]; then
    missing "$1" "$2 is not a file of $3:$4"
  elif [ -n "$5" ]; then
    case "$(sha256sum <"$2")" in
      "$5 "*) ;;
      *) missing "$1" "$2 has another content" ;;
    esac
  fi
}

must_not_exist() {
  if [ -e "$2" ] || [ -L "$2" ]; then missing "$1" "$2 is still there"; fi
}

must_line() {
  # $3, $4 and $5: the lines that the plant appended, with a tab between two of them. They must be in one paragraph,
  # because a line such as "Status: install ok installed" is in the file of every machine.
  block="$3$tab$4$tab$5" awk '
    function judge(i) {
      for (i = 1; i <= n; i++) if (want[i] != "" && !(want[i] in have)) return
      found = 1
    }
    BEGIN { n = split(ENVIRON["block"], want, "\t") }
    /^$/ { judge(); split("", have); next }
    { have[$0] = 1 }
    END { judge(); exit !found }' "$2" 2>/dev/null ||
    missing "$1" "$2 has no paragraph with the lines $3 $4 $5"
}

must_field() {
  # $3: the name of the entry. $4: the number of the field. $5: its value.
  awk -F: -v name="$3" -v field="$4" -v value="$5" \
    '$1 == name { found = 1; if ($field "" != value "") other = 1 } END { exit (!found || other) }' "$2" ||
    missing "$1" "field $4 of $3 in $2 is not '$5'"
}

must_unit() {
  # $3: enabled, disabled, stopped, which is disabled and not active, masked or unmasked.
  state=$(systemctl is-enabled -- "$2" 2>/dev/null || true)
  case "$3 $state" in
    'enabled ' | 'enabled disabled' | 'enabled masked'* | 'enabled not-found') ;;
    'disabled enabled'* | 'stopped enabled'* | 'unmasked masked'*) ;;
    'masked masked') return 0 ;;
    masked*) ;;
    stopped*) if ! systemctl is-active --quiet -- "$2"; then return 0; fi ;;
    *) return 0 ;;
  esac
  missing "$1" "the unit $2 is not $3 but '$state'"
}

must_sysctl() {
  if [ "$(sysctl -n "$2" | tr -s '\t ' ' ')" != "$3" ]; then missing "$1" "$2 is not $3"; fi
}

must_module() {
  if lsmod | grep "^$(printf '%s' "$2" | tr - _) " >/dev/null; then return 0; fi
  if [ "$(modinfo -F filename -- "$2" 2>/dev/null)" = '(builtin)' ]; then return 0; fi
  missing "$1" "the kernel does not have the module $2"
}

must_no_failed_unit() {
  # $@: the units that a plant names, without .service or .timer.
  # A package can install well while one of its services fails. One plant wants a failed unit, and no other may be there.
  # A oneshot program that a timer starts, such as apt-daily, can fail for a reason of the network. It only gives a
  # line when no plant names it. A systemctl without an answer ends the script.
  units=$(systemctl list-units --failed --plain --no-legend)
  for unit in $(echo "$units" | awk '$1 != "seawall-range-failed.service" { print $1 }'); do
    kind=$(systemctl show -p Type -p TriggeredBy -- "$unit")
    named=
    case " $* " in *" ${unit%.service} "*) named=1 ;; esac
    if [ -z "$named" ] && echo "$kind" | grep -qx 'Type=oneshot' &&
      echo "$kind" | grep -Eq '^TriggeredBy=.*\.timer( |$)'; then
      echo "plants.sh: the unit $unit failed. A timer starts it and no plant names it, so the script goes on" >&2
      continue
    fi
    echo "plants.sh: the unit $unit failed, and no plant wants that" >&2
    lost=1
  done
}

check_plants() {
  # Runs the checks on standard input. A line has the name of a function must_*, the check id and the words, with a
  # tab after each.
  tab=$(printf '\t')
  while IFS=$tab read -r check id one two three four <&3; do
    "must_$check" "$id" "$one" "$two" "$three" "$four"
  done 3<&0 </dev/null
}

must_mount() {
  # $3: the options of the line in /etc/fstab.
  if ! mountpoint -q "$2" ||
    ! awk -v folder="$2" -v options="$3" '$2 == folder && $4 == options { found = 1 } END { exit !found }' /etc/fstab; then
    missing "$1" "$2 is not mounted from the second disk with $3"
  fi
}
"#;

/// The actions of one plant, with the check id.
type Part<'a> = (&'a str, Vec<&'a Action>);

/// The commands of the plants, after the functions that they need. Empty for a machine without actions.
pub fn body(selected: &[(&Plant, &[Action])], role: Role) -> String {
    let parts = selected
        .iter()
        .map(|(plant, actions)| (plant.check(), actions.iter().collect()))
        .collect();
    let read = selected
        .iter()
        .flat_map(|(plant, _)| plant.values())
        .flat_map(|value| &value.key.words)
        .map(String::as_str);
    text(parts, read.collect(), role)
}

/// The names in the arguments of must_no_failed_unit: the services and timers that a plant starts, stops or reads.
fn named_units(parts: &[Part], read: Vec<&str>) -> String {
    let started = parts
        .iter()
        .flat_map(|(_, actions)| actions)
        .filter_map(|a| match a {
            Action::Systemctl { unit, .. } => Some(unit.as_str()),
            _ => None,
        });
    let names: BTreeSet<&str> = started
        .chain(read)
        .filter_map(|unit| {
            unit.strip_suffix(".service")
                .or(unit.strip_suffix(".timer"))
        })
        .collect();
    names.iter().map(|name| format!(" {}", q(name))).collect()
}

/// `read` has the arguments of the facts that the plants change.
fn text(mut parts: Vec<Part>, read: Vec<&str>, role: Role) -> String {
    parts.retain(|(_, actions)| !actions.is_empty());
    if parts.is_empty() {
        return String::new();
    }
    // The checks follow the order of range/plants.toml, so that the last plant of a file counts.
    let checks = checks(&parts);
    let named = named_units(&parts, read);
    let packages = Packages::take(&mut parts);
    drop_repeated_reloads(&mut parts);

    let mut out = CHECKS.to_string();
    // Whether something changed since systemd last read its files.
    let mut changed = true;
    for (index, (id, actions)) in parts.iter().enumerate() {
        if packages.first == Some(index) {
            out.push_str(&packages.commands(role));
            changed = true;
        }
        if actions.is_empty() {
            continue;
        }
        out.push_str(&format!("\n# {id}\n"));
        for action in actions {
            let unit = matches!(action, Action::Systemctl { .. });
            if unit && changed {
                out.push_str("systemctl daemon-reload\n");
            }
            changed = !unit;
            out.push_str(&commands(action, role));
            if let Action::InstallPackage { name, version } = action {
                out.push_str("read_packages\n");
                out.push_str(&must_package(id, name, version, role));
            }
        }
    }
    out.push_str("\n# Each plant took effect.\nstep plant-check\n");
    out.push_str(&format!(
        "check_plants <<'PLANTS'\n{checks}PLANTS\nmust_no_failed_unit{named}\nmust_end\n"
    ));
    out
}

/// The package calls of all plants but those of OWN_CALL.
#[derive(Default)]
struct Packages<'a> {
    /// The index of the first plant with a package. The calls stand before it.
    first: Option<usize>,
    /// The files that a package reads at its first start.
    files: Vec<&'a Action>,
    /// The check id, the name and the version of each package to install.
    install: Vec<(&'a str, &'a str, &'a str)>,
    /// The check id and the name of each package to remove.
    remove: Vec<(&'a str, &'a str)>,
}

impl<'a> Packages<'a> {
    /// Takes the package actions out of the plants, with the files that must come before them.
    fn take(parts: &mut [Part<'a>]) -> Packages<'a> {
        let mut packages = Packages::default();
        for index in 0..parts.len() {
            let id = parts[index].0;
            for action in std::mem::take(&mut parts[index].1) {
                match action {
                    Action::InstallPackage { name, version }
                        if !OWN_CALL.contains(&name.as_str()) =>
                    {
                        for (package, folder) in READ_AT_FIRST_START {
                            if package == name {
                                for (_, before) in &mut parts[..index] {
                                    packages.take_files(before, |path| path.starts_with(folder));
                                }
                            }
                        }
                        // What the plant does before its package, it does for the first start.
                        packages.take_files(&mut parts[index].1, |_| true);
                        if !packages.install.iter().any(|(_, n, _)| n == name) {
                            packages.install.push((id, name, version));
                        }
                    }
                    Action::RemovePackage { name } => packages.remove.push((id, name)),
                    other => {
                        parts[index].1.push(other);
                        continue;
                    }
                }
                packages.first.get_or_insert(index);
            }
        }
        packages
    }

    /// Takes the files of these paths out of the actions.
    fn take_files(&mut self, actions: &mut Vec<&'a Action>, wanted: impl Fn(&str) -> bool) {
        for action in std::mem::take(actions) {
            match action {
                Action::WriteFile { path, .. } | Action::Remove { path } if wanted(path) => {
                    // Of two equal actions, the last one counts: another file can stand between them.
                    self.files.retain(|before| *before != action);
                    self.files.push(action);
                }
                _ => actions.push(action),
            }
        }
    }

    fn commands(&self, role: Role) -> String {
        let mut out = String::from(
            "\n# The packages of the plants, after the files that they read at their first start.\n",
        );
        for action in &self.files {
            out.push_str(&commands(action, role));
        }
        out.push_str("step plant-install\n");
        let words = |words: Vec<String>| words.join(" ");
        if !self.remove.is_empty() {
            let names = words(self.remove.iter().map(|(_, name)| q(name)).collect());
            out.push_str(&format!("{APT_GET} purge {names}\n"));
        }
        if !self.install.is_empty() {
            let versions = self
                .install
                .iter()
                .map(|(_, name, version)| q(&format!("{name}={version}")));
            out.push_str(&format!(
                "{APT_GET} install {}\n",
                words(versions.collect())
            ));
            if role == Role::Planted {
                let names = words(self.install.iter().map(|(_, name, _)| q(name)).collect());
                out.push_str(&format!("apt-mark hold {names}\n"));
            }
        }
        out.push_str("read_packages\n");
        for (id, name) in &self.remove {
            out.push_str(&format!("must_no_package {} {}\n", q(id), q(name)));
        }
        for (id, name, version) in &self.install {
            out.push_str(&must_package(id, name, version, role));
        }
        out.push_str("step plant-settings\n");
        out
    }
}

/// The check of one installed package. Only a planted machine holds it.
fn must_package(id: &str, name: &str, version: &str, role: Role) -> String {
    let state = match role {
        Role::Planted => "hold ok installed",
        _ => "install ok installed",
    };
    format!(
        "must_package {} {} {}\n",
        q(id),
        q(&format!("{name}={version}")),
        q(state)
    )
}

/// Keeps only the last of the same reloads of a unit: it reads the files of all the plants before it.
fn drop_repeated_reloads(parts: &mut [Part]) {
    let mut later = Vec::new();
    for (_, actions) in parts.iter_mut().rev() {
        let mut kept = Vec::new();
        for action in std::mem::take(actions).into_iter().rev() {
            if let Action::Systemctl {
                verb: Verb::TryReloadOrRestart,
                unit,
            } = action
            {
                if later.contains(&unit) {
                    continue;
                }
                later.push(unit);
            }
            kept.push(action);
        }
        kept.reverse();
        *actions = kept;
    }
}

/// What must be true at the end of the script.
#[derive(Debug, Clone, PartialEq)]
enum Must<'a> {
    /// A file with its owner and group. The content is None when something else writes to the file.
    File {
        path: &'a str,
        owner: &'a str,
        group: &'a str,
        content: Option<String>,
    },
    Mode {
        path: &'a str,
        mode: &'a str,
    },
    NotExist {
        path: &'a str,
    },
    Line {
        path: &'a str,
        line: &'a str,
    },
    Field {
        path: &'a str,
        name: &'a str,
        field: usize,
        value: &'a str,
    },
    Unit {
        unit: &'a str,
        state: &'static str,
    },
    Sysctl {
        key: &'a str,
        value: &'a str,
    },
    Module {
        module: &'a str,
    },
    Mount {
        folder: &'a str,
        options: String,
    },
}

impl Must<'_> {
    fn path(&self) -> Option<&str> {
        match self {
            Must::File { path, .. }
            | Must::Mode { path, .. }
            | Must::NotExist { path }
            | Must::Line { path, .. }
            | Must::Field { path, .. } => Some(path),
            _ => None,
        }
    }

    /// The line for the function check_plants. Its words come last when they can be empty.
    fn command(&self, id: &str) -> String {
        let (name, words) = match self {
            Must::File {
                path,
                owner,
                group,
                content,
            } => {
                let sum = content
                    .as_ref()
                    .map(|c| sha256(c.as_bytes()))
                    .unwrap_or_default();
                (
                    "file",
                    vec![path.to_string(), owner.to_string(), group.to_string(), sum],
                )
            }
            Must::Mode { path, mode } => ("mode", vec![path.to_string(), mode.to_string()]),
            Must::NotExist { path } => ("not_exist", vec![path.to_string()]),
            Must::Line { path, line } => ("line", vec![path.to_string(), line.to_string()]),
            Must::Field {
                path,
                name,
                field,
                value,
            } => (
                "field",
                vec![
                    path.to_string(),
                    name.to_string(),
                    field.to_string(),
                    value.to_string(),
                ],
            ),
            Must::Unit { unit, state } => ("unit", vec![unit.to_string(), state.to_string()]),
            Must::Sysctl { key, value } => ("sysctl", vec![key.to_string(), value.to_string()]),
            Must::Module { module } => ("module", vec![module.to_string()]),
            Must::Mount { folder, options } => {
                ("mount", vec![folder.to_string(), options.to_string()])
            }
        };
        format!("{name}\t{id}\t{}\n", words.join("\t"))
    }
}

/// The checks of the state that all actions together leave. A later action can undo a part of an earlier one: the
/// check of that part goes, and the later plant has its own.
fn checks(parts: &[Part]) -> String {
    let mut musts: Vec<(&str, Must)> = Vec::new();
    for (id, actions) in parts {
        for action in actions {
            for must in after(action, &mut musts) {
                musts.push((id, must));
            }
        }
    }
    let mut out = String::new();
    let mut before = None;
    for (id, must) in &musts {
        // The lines that one plant appends to one file are one check.
        if let Must::Line { path, line } = must {
            if before == Some((id, path)) {
                out.pop();
                out.push_str(&format!("\t{line}\n"));
                continue;
            }
            before = Some((id, path));
        } else {
            before = None;
        }
        out.push_str(&must.command(id));
    }
    out
}

/// Takes the checks that the action undoes out of the list, and gives the checks of the action.
fn after<'a>(action: &'a Action, musts: &mut Vec<(&'a str, Must<'a>)>) -> Vec<Must<'a>> {
    match action {
        Action::WriteFile {
            path,
            content,
            mode,
            owner,
            group,
        } => {
            musts.retain(|(_, m)| m.path() != Some(path));
            // Programs write to a log while the script runs.
            let content = (!path.starts_with("/var/log/")).then(|| content.clone());
            vec![
                Must::File {
                    path,
                    owner,
                    group,
                    content,
                },
                Must::Mode { path, mode },
            ]
        }
        Action::AppendLine { path, line } => {
            for (_, must) in musts.iter_mut() {
                if let Must::File {
                    path: p,
                    content: Some(content),
                    ..
                } = must
                    && p == path
                {
                    if !content.is_empty() && !content.ends_with('\n') {
                        content.push('\n');
                    }
                    content.push_str(line);
                    content.push('\n');
                }
            }
            // An empty line proves nothing: most files have one.
            if line.is_empty() {
                return Vec::new();
            }
            vec![Must::Line { path, line }]
        }
        Action::Chmod { path, mode } => {
            musts.retain(|(_, m)| !matches!(m, Must::Mode { path: p, .. } if p == path));
            vec![Must::Mode { path, mode }]
        }
        Action::SetField {
            path,
            name,
            field,
            value,
        } => {
            let entry = format!("{name}:");
            musts.retain(|(_, m)| match m {
                Must::Line { path: p, line } => !(p == path && line.starts_with(&entry)),
                Must::Field {
                    path: p,
                    name: n,
                    field: f,
                    ..
                } => !(p == path && n == name && f == field),
                _ => true,
            });
            other_content(musts, path);
            vec![Must::Field {
                path,
                name,
                field: *field,
                value,
            }]
        }
        Action::Remove { path } => {
            musts.retain(|(_, m)| m.path() != Some(path));
            vec![Must::NotExist { path }]
        }
        Action::Useradd { name, password, .. } => {
            account_files_change(musts);
            let Password::Empty = password;
            vec![
                Must::Field {
                    path: "/etc/passwd",
                    name,
                    field: 1,
                    value: name,
                },
                Must::Field {
                    path: "/etc/shadow",
                    name,
                    field: 2,
                    value: "",
                },
            ]
        }
        Action::Groupadd { name } => {
            account_files_change(musts);
            vec![Must::Field {
                path: "/etc/group",
                name,
                field: 1,
                value: name,
            }]
        }
        Action::Sysctl { key, value } => {
            musts.retain(|(_, m)| !matches!(m, Must::Sysctl { key: k, .. } if k == key));
            vec![Must::Sysctl { key, value }]
        }
        Action::Modprobe { module } => {
            musts.retain(|(_, m)| !matches!(m, Must::Module { module: other } if other == module));
            vec![Must::Module { module }]
        }
        Action::Systemctl { verb, unit } => {
            let state = match verb {
                Verb::EnableNow => "enabled",
                Verb::Disable => "disabled",
                Verb::DisableNow => "stopped",
                Verb::MaskNow => "masked",
                Verb::Unmask => "unmasked",
                Verb::TryReloadOrRestart => return Vec::new(),
            };
            musts.retain(|(_, m)| !matches!(m, Must::Unit { unit: u, .. } if u == unit));
            vec![Must::Unit { unit, state }]
        }
        Action::SecondDisk { folder, options } => {
            let options: String = options.iter().map(|o| format!(",{o}")).collect();
            musts.retain(|(_, m)| !matches!(m, Must::Mount { folder: f, .. } if f == folder));
            vec![Must::Mount {
                folder,
                options: format!("bind{options}"),
            }]
        }
        // The check of a package stands right after its call, because a plant can write an entry of
        // /var/lib/dpkg/status that dpkg-query cannot read.
        Action::InstallPackage { .. } | Action::RemovePackage { .. } => Vec::new(),
    }
}

/// The file no longer has the content that a plant wrote.
fn other_content(musts: &mut [(&str, Must)], path: &str) {
    for (_, must) in musts {
        if let Must::File {
            path: p, content, ..
        } = must
            && *p == path
        {
            *content = None;
        }
    }
}

/// useradd and groupadd write the account files, and make their backups again.
fn account_files_change(musts: &mut Vec<(&str, Must)>) {
    for file in ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"] {
        other_content(musts, file);
        let backup = format!("{file}-");
        musts.retain(|(_, m)| m.path() != Some(&backup));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;
    use std::process::Command;

    use checks::Library;
    use checks::plants::Plants;

    use super::*;
    use crate::SECOND_DISK;
    use crate::tests::Temp;

    /// Shell functions in place of the programs that would change this host, each with its state in $STATE. Functions
    /// and not programs, because a script makes hundreds of calls. The script gets _ for the - of a name. The owners
    /// are in a variable, because only root can give a file to another account.
    const PROGRAMS: &str = r#"
owners=
second_disk() { echo "/copy $1 none $2 0 0" >>"$ROOT/etc/fstab"; }
mountpoint() { grep -q " $2 none " "$ROOT/etc/fstab"; }
systemctl() {
  verb=$1
  now=
  for word; do
    if [ "$word" = --now ]; then now=1; fi
    unit=$STATE/units/$word
  done
  case $verb in
    enable) echo enabled >"$unit"; if [ -n "$now" ]; then : >"$unit.active"; fi ;;
    disable) echo disabled >"$unit"; if [ -n "$now" ]; then rm -f "$unit.active"; fi ;;
    mask) echo masked >"$unit"; rm -f "$unit.active" ;;
    unmask) if grep -q masked "$unit"; then echo disabled >"$unit"; fi ;;
    is-enabled) cat "$unit"; return 1 ;;
    is-active) [ -e "$unit.active" ] ;;
    show) if [ "$*" = "show -p Type -p TriggeredBy -- ${unit##*/}" ]; then cat "$unit.show"; else return 1; fi ;;
    list-units)
      if grep -qx 'no answer' "$STATE/failed"; then return 1; fi
      if [ "$*" = 'list-units --failed --plain --no-legend' ]; then cat "$STATE/failed"; fi
      ;;
  esac
}
apt_get() {
  until [ "$1" = install ] || [ "$1" = purge ]; do shift; done
  verb=$1
  shift
  for word; do
    grep -v "^${word%%=*}=" "$STATE/dpkg" >"$STATE/dpkg.new" || true
    if [ "$verb" = install ]; then echo "$word install ok installed" >>"$STATE/dpkg.new"; fi
    mv "$STATE/dpkg.new" "$STATE/dpkg"
  done
}
apt_mark() {
  shift
  for word; do
    sed "s/^\($word=[^ ]*\) install /\1 hold /" "$STATE/dpkg" >"$STATE/dpkg.new"
    mv "$STATE/dpkg.new" "$STATE/dpkg"
  done
}
dpkg_query() { cat "$STATE/dpkg"; }
sysctl() {
  if [ "$1" = -n ]; then cat "$STATE/sysctl/$2"; else echo "${3#*=}" >"$STATE/sysctl/${3%%=*}"; fi
}
modprobe() { echo "$2 16384 0" | tr - _ >>"$STATE/modules"; }
lsmod() { cat "$STATE/modules"; }
modinfo() { return 1; }
mkdir() { [ -d "$2" ] || command mkdir "$@"; }
install() {
  if [ -e "$8" ]; then rm -f "$8"; fi
  : >"$8"
  chmod "$6" "$8"
  owners="$owners
$8 $2 $4
"
}
find() {
  if [ "$6" != -user ]; then command find "$@"; return; fi
  case $owners in
    *"
$2 $7 $9
"*) command find -H "$2" -prune -type f ;;
  esac
}
useradd() {
  echo "$6:x:$3:$3::/home/$6:$5" >>"$ROOT/etc/passwd"
  echo "$6:!:20000:0:99999:7:::" >>"$ROOT/etc/shadow"
  mkdir -p "$ROOT/home/$6"
}
passwd() {
  sed "s/^$2:[^:]*:/$2::/" "$ROOT/etc/shadow" >"$STATE/shadow"
  cat "$STATE/shadow" >"$ROOT/etc/shadow"
}
groupadd() { echo "$2:x:1001:" >>"$ROOT/etc/group"; }
"#;

    /// A folder in place of a machine whose image has the opposite of what the actions make.
    struct Machine(Temp);

    impl Machine {
        fn new(name: &str, actions: &[&Action]) -> Machine {
            let machine = Machine(Temp::new(name));
            // On macOS, a new file gets the group of its folder, and chmod drops the setgid bit of a file whose group the
            // user is not in.
            let status = Command::new("sh")
                .args(["-c", r#"chgrp "$(id -g)" "$1""#, "sh", &machine.0.path("")])
                .status()
                .unwrap();
            assert!(status.success());
            for folder in ["state/units", "state/sysctl", "root/etc", "root/home"] {
                std::fs::create_dir_all(machine.0.path(folder)).unwrap();
            }
            for file in ["dpkg", "modules", "failed"] {
                machine.write(&format!("state/{file}"), "");
            }
            for file in ["passwd", "shadow", "group"] {
                machine.write(
                    &format!("root/etc/{file}"),
                    "root:*:1:::::\ndaemon:*:1:::::\nshadow:*:1:\n",
                );
                machine.chmod(&format!("root/etc/{file}"), "701");
            }
            machine.write("root/etc/fstab", "");
            let paths: Vec<&str> = actions.iter().filter_map(|a| path_of(a)).collect();
            for action in actions {
                match action {
                    Action::Chmod { path, .. } if !path.starts_with("/home/") => {
                        let folder = paths.iter().any(|p| p.starts_with(&format!("{path}/")));
                        machine.image_has(path, folder);
                    }
                    Action::Remove { path } | Action::AppendLine { path, .. } => {
                        machine.image_has(path, false)
                    }
                    Action::RemovePackage { name } => {
                        let old = machine.read("state/dpkg");
                        machine.write(
                            "state/dpkg",
                            &format!("{old}{name}=1 install ok installed\n"),
                        );
                    }
                    Action::Sysctl { key, .. } => {
                        machine.write(&format!("state/sysctl/{key}"), "other\n")
                    }
                    Action::Systemctl { verb, unit } => {
                        let state = match verb {
                            Verb::EnableNow => "disabled\n",
                            Verb::Unmask => "masked\n",
                            _ => "enabled\n",
                        };
                        machine.write(&format!("state/units/{unit}"), state);
                        machine.write(&format!("state/units/{unit}.active"), "");
                    }
                    _ => {}
                }
            }
            machine
        }

        fn image_has(&self, path: &str, folder: bool) {
            let path = format!("root{path}");
            if Path::new(&self.0.path(&path)).exists() {
                return;
            }
            if folder {
                std::fs::create_dir_all(self.0.path(&path)).unwrap();
            } else {
                self.write(&path, "the image\n");
            }
            self.chmod(&path, "701");
        }

        fn write(&self, name: &str, text: &str) {
            let path = self.0.path(name);
            std::fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.0.path(name)).unwrap()
        }

        fn chmod(&self, name: &str, mode: &str) {
            let status = Command::new("chmod")
                .args([mode, &self.0.path(name)])
                .status()
                .unwrap();
            assert!(status.success());
        }

        /// Runs the body of a script. Gives whether it ended well, and its lines on standard error.
        fn run(&self, body: &str) -> (bool, Vec<String>) {
            let root = self.0.path("root");
            // Only root can write into a file of the mode 0440. The content of a file stays as it is.
            let body = body
                .replace("'0440'", "'0640'")
                .replace("\t0440\n", "\t0640\n")
                .replace("printf '%s' '/", "printf '%s' '\u{1}")
                .replace("'/", &format!("'{root}/"))
                .replace("\t/", &format!("\t{root}/"))
                .replace('\u{1}', "/")
                .replace(" /etc/fstab;", &format!(" '{root}/etc/fstab';"))
                .replace(" apt-get -y ", " apt_get -y ")
                .replace("apt-mark hold ", "apt_mark hold ")
                .replace("dpkg-query -W ", "dpkg_query -W ");
            self.write("script", &format!("set -eu\numask 022\n{PROGRAMS}{body}"));
            let output = Command::new("sh")
                .arg(self.0.path("script"))
                .env("STATE", self.0.path("state"))
                .env("ROOT", &root)
                .env_remove("SEAWALL_RANGE_CONSOLE")
                .output()
                .unwrap();
            let lines = String::from_utf8(output.stderr)
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect();
            (output.status.success(), lines)
        }
    }

    fn path_of(action: &Action) -> Option<&str> {
        match action {
            Action::WriteFile { path, .. }
            | Action::AppendLine { path, .. }
            | Action::Chmod { path, .. }
            | Action::SetField { path, .. }
            | Action::Remove { path } => Some(path),
            _ => None,
        }
    }

    const RELEASES: [&str; 4] = ["debian 12", "debian 13", "ubuntu 22.04", "ubuntu 24.04"];

    fn with_plants(test: impl Fn(&Plants)) {
        let library = Library::built_in().unwrap();
        let text = std::fs::read_to_string(crate::root().join("range/plants.toml")).unwrap();
        test(&Plants::parse(&text, &library).unwrap());
    }

    /// Every script that a machine can get, with a name and its actions.
    fn every_script<'a>(
        plants: &'a Plants,
        test: impl Fn(&str, Role, &[(&'a str, &'a Action)], &str),
    ) {
        for release in RELEASES {
            let variants: BTreeSet<&str> = plants
                .plants()
                .iter()
                .filter(|p| p.distributions().iter().any(|d| d == release))
                .filter_map(Plant::variant)
                .collect();
            let mut runs = vec![(Role::Clean, None), (Role::Planted, None)];
            runs.extend(variants.into_iter().map(|v| (Role::Planted, Some(v))));
            for (role, variant) in runs {
                let selected = plants.selected(role, release, variant).unwrap();
                let actions: Vec<(&str, &Action)> = selected
                    .iter()
                    .flat_map(|(plant, actions)| actions.iter().map(|a| (plant.check(), a)))
                    .collect();
                let name = format!("{release} {} {}", role.name(), variant.unwrap_or("none"));
                test(&name, role, &actions, &body(&selected, role));
            }
        }
    }

    /// The script without the commands of the plants: the functions and the checks.
    fn only_checks(body: &str) -> String {
        let (functions, rest) = body.split_once("\n# ").unwrap();
        let (rest, plants) = rest.split_once("\ncheck_plants ").unwrap();
        let packages: Vec<&str> = rest
            .lines()
            .filter(|l| l.starts_with("must_") || *l == "read_packages")
            .collect();
        format!(
            "{functions}\n{}\ncheck_plants {plants}",
            packages.join("\n")
        )
    }

    /// The check id of each check in the script.
    fn checked(body: &str) -> Vec<&str> {
        let (packages, plants) = body.split_once("\ncheck_plants <<'PLANTS'\n").unwrap();
        let packages = packages
            .lines()
            .filter(|l| l.starts_with("must_") && l.contains('\''))
            .map(|l| l.split('\'').nth(1).unwrap());
        let (plants, _) = plants.split_once("\nPLANTS\n").unwrap();
        let plants = plants.lines().map(|l| l.split('\t').nth(1).unwrap());
        packages.chain(plants).collect()
    }

    /// The scripts of the clean and the planted machines pass their own checks. On a machine where no plant ran, each
    /// check fails, so none of them passes for another reason than its plant.
    #[test]
    fn each_check_of_the_real_scripts_needs_its_plant() {
        with_plants(|plants| {
            let scripts = RefCell::new(Vec::new());
            every_script(plants, |name, _, actions, body| {
                if name.ends_with(" none") {
                    let actions: Vec<&Action> = actions.iter().map(|(_, a)| *a).collect();
                    let script = (name.replace(' ', "-"), actions, body.to_string());
                    scripts.borrow_mut().push(script);
                }
            });
            // Two at a time, because each script starts about 2000 programs.
            for pair in scripts.into_inner().chunks(2) {
                std::thread::scope(|scope| {
                    for (name, actions, body) in pair {
                        scope.spawn(move || each_check_needs_its_plant(name, actions, body));
                    }
                });
            }
        });
    }

    fn each_check_needs_its_plant(name: &str, actions: &[&Action], body: &str) {
        let (ends_well, lines) = Machine::new(name, actions).run(body);
        assert!(ends_well && lines.is_empty(), "{name}: {lines:#?}");

        let checks = only_checks(body);
        let (ends_well, lines) = Machine::new(name, actions).run(&checks);
        assert!(!ends_well, "{name}");
        let checks = checked(&checks);
        let silent: Vec<&&str> = checks
            .iter()
            .filter(|id| {
                let start = format!("the plant {id} did not");
                !lines.iter().any(|l| l.contains(&start))
            })
            .collect();
        assert!(silent.is_empty(), "{name}: {silent:#?}");
        assert_eq!(lines.len(), checks.len(), "{name}: {lines:#?}");
    }

    /// One action of each kind. Without the commands of any one of them, the script fails and names its plant.
    #[test]
    fn a_script_without_one_of_its_plants_fails() {
        let s = str::to_string;
        let unit = |verb, unit| Action::Systemctl {
            verb,
            unit: s(unit),
        };
        let install = |name| Action::InstallPackage {
            name: s(name),
            version: s("1:2.0-1"),
        };
        let plants = [
            (
                "disk",
                Action::SecondDisk {
                    folder: s("/var"),
                    options: vec![s("nodev")],
                },
            ),
            (
                "file",
                Action::WriteFile {
                    path: s("/etc/a/b"),
                    content: s("it's\n"),
                    mode: s("0640"),
                    owner: s("root"),
                    group: s("adm"),
                },
            ),
            (
                "line",
                Action::AppendLine {
                    path: s("/etc/c"),
                    line: s("-x it's"),
                },
            ),
            (
                "mode",
                Action::Chmod {
                    path: s("/etc/d"),
                    mode: s("0666"),
                },
            ),
            (
                "setgid",
                Action::Chmod {
                    path: s("/etc/e"),
                    mode: s("2757"),
                },
            ),
            ("remove", Action::Remove { path: s("/etc/f") }),
            ("enable", unit(Verb::EnableNow, "a.service")),
            ("disable", unit(Verb::Disable, "b.service")),
            ("stop", unit(Verb::DisableNow, "c.service")),
            ("mask", unit(Verb::MaskNow, "d.service")),
            ("unmask", unit(Verb::Unmask, "e.service")),
            ("install", install("one")),
            ("another", install("two")),
            ("own-call", install("ypserv")),
            ("purge", Action::RemovePackage { name: s("three") }),
            ("group", Action::Groupadd { name: s("sugroup") }),
            (
                "account",
                Action::Useradd {
                    name: s("guest"),
                    uid: 2000,
                    shell: s("/bin/sh"),
                    password: Password::Empty,
                },
            ),
            (
                "field",
                Action::SetField {
                    path: s("/etc/shadow"),
                    name: s("root"),
                    field: 2,
                    value: s("x"),
                },
            ),
            (
                "sysctl",
                Action::Sysctl {
                    key: s("kernel.printk"),
                    value: s("4 4 1"),
                },
            ),
            (
                "module",
                Action::Modprobe {
                    module: s("usb-storage"),
                },
            ),
        ];
        let actions: Vec<&Action> = plants.iter().map(|(_, a)| a).collect();
        for role in [Role::Clean, Role::Planted] {
            let whole = text(
                plants.iter().map(|(id, a)| (*id, vec![a])).collect(),
                Vec::new(),
                role,
            );
            let (ends_well, lines) = Machine::new("whole", &actions).run(&whole);
            assert!(ends_well && lines.is_empty(), "{lines:#?}");
            for (id, action) in &plants {
                let lost = match action {
                    Action::InstallPackage { name, .. } if name != "ypserv" => {
                        let word = format!(" '{name}=1:2.0-1'");
                        let lines = whole.lines().map(|line| match line.starts_with(APT_GET) {
                            true => line.replace(&word, ""),
                            false => line.to_string(),
                        });
                        lines.collect::<Vec<_>>().join("\n")
                    }
                    Action::RemovePackage { .. } => whole.replace(" purge 'three'", " purge"),
                    _ => whole.replacen(&commands(action, role), "", 1),
                };
                assert_ne!(lost, whole, "{id}");
                let (ends_well, lines) = Machine::new("lost", &actions).run(&lost);
                let start = format!("plants.sh: the plant {id} did not take effect: ");
                assert!(!ends_well, "{id}");
                assert!(
                    !lines.is_empty() && lines.iter().all(|l| l.starts_with(&start)),
                    "{id}: {lines:#?}"
                );
            }
        }
    }

    /// Each action of each plant is in the script, in the order of range/plants.toml, but for the packages with the
    /// files before them and the repeated reloads.
    #[test]
    fn no_action_is_lost() {
        with_plants(|plants| {
            every_script(plants, |name, role, actions, body| {
                let start = body
                    .find("\n# The packages of the plants")
                    .unwrap_or(body.len());
                let block = &body[start..];
                let block = &block[..block.find("step plant-settings\n").unwrap_or(0)];
                let mut at = 0;
                let mut moved = 0;
                for (id, action) in actions {
                    let one = commands(action, role);
                    match action {
                        Action::InstallPackage {
                            name: package,
                            version,
                        } if !OWN_CALL.contains(&package.as_str()) => {
                            let line = |start: &str, word: String| {
                                block.lines().any(|l| {
                                    l.contains(start)
                                        && format!("{l} ").contains(&format!(" {word} "))
                                })
                            };
                            assert!(
                                line(" install ", q(&format!("{package}={version}"))),
                                "{name}: {package}"
                            );
                            assert_eq!(
                                line("apt-mark hold ", q(package)),
                                role == Role::Planted,
                                "{name}: {package}"
                            );
                            assert!(
                                block.contains(&must_package(id, package, version, role)),
                                "{name}: {package}"
                            );
                        }
                        Action::RemovePackage { name: package } => {
                            let line = block.lines().find(|l| l.contains(" purge ")).unwrap();
                            assert!(
                                format!("{line} ").contains(&format!(" {} ", q(package))),
                                "{name}: {package}"
                            );
                        }
                        Action::Systemctl {
                            verb: Verb::TryReloadOrRestart,
                            ..
                        } => {
                            assert_eq!(body.matches(&one).count(), 1, "{name}: {one}");
                        }
                        _ => match body[at..].find(&one) {
                            Some(found) => at += found + one.len(),
                            None => {
                                assert!(block.contains(&one), "{name}: {id}: {one}");
                                moved += 1;
                            }
                        },
                    }
                }
                assert!(moved < 60, "{name}: {moved} actions out of their order");
            });
        });
    }

    /// One call for each kind, and the first starts of the packages find what they need.
    #[test]
    fn the_packages_come_in_one_call_after_their_files() {
        with_plants(|plants| {
            every_script(plants, |name, role, actions, body| {
                let calls: Vec<&str> = body.lines().filter(|l| l.starts_with(APT_GET)).collect();
                let count = |word: &str| {
                    calls
                        .iter()
                        .filter(|l| l.contains(&format!(" {word} ")))
                        .count()
                };
                assert!(count("purge") <= 1, "{name}");
                // By name, and not from the tables of the program, so that a lost row fails.
                let own = ["ypserv", "inetutils-telnetd", "autofs"]
                    .iter()
                    .filter(|p| body.contains(&format!(" install '{p}=")))
                    .count();
                assert_eq!(own, if role == Role::Planted { 3 } else { 0 }, "{name}");
                assert_eq!(count("install"), own + 1, "{name}");
                if let Some(call) = body.find(" 'autofs=") {
                    assert!(body.find(" 'nfs-kernel-server=").unwrap() < call, "{name}");
                }
                // A package with a file in this folder restarts rsyslog, which then runs with the settings of the
                // plants and opens the port of one of them.
                if let Some(at) = body.find(">'/etc/rsyslog.d/") {
                    assert!(body.rfind(APT_GET).unwrap() < at, "{name}: a call after it");
                }
                if let Some(call) = body.find(" 'auditd=") {
                    for (_, action) in actions {
                        if let Action::WriteFile { path, .. } | Action::Remove { path } = action
                            && path.starts_with("/etc/audit/rules.d/")
                        {
                            assert!(
                                body.find(&commands(action, role)).unwrap() < call,
                                "{name}: {path}"
                            );
                        }
                    }
                }
                // A file that the plant of the package writes itself.
                for file in [
                    "/etc/dnsmasq.d/seawall-range.conf",
                    "/etc/squid/conf.d/seawall-range.conf",
                    "/etc/lightdm/lightdm.conf.d/90-seawall-range.conf",
                ] {
                    if let Some(at) = body.find(&format!(">'{file}'")) {
                        assert!(
                            at < body.find("step plant-install\n").unwrap(),
                            "{name}: {file}"
                        );
                    }
                }
            });
        });
    }

    /// systemd reads its files again before each command on a unit, when something changed. The one reload of ssh.service
    /// comes after the last setting of sshd.
    #[test]
    fn a_reload_comes_after_the_last_change() {
        let ssh = protocol::names::ssh(protocol::release::Family::Debian).service;
        let reload = format!("systemctl try-reload-or-restart -- '{ssh}'\n");
        with_plants(|plants| {
            every_script(plants, |name, _, _, body| {
                let (_, commands) = body.split_once("\n# ").unwrap();
                let (commands, _) = commands.split_once("\n# Each plant took effect.").unwrap();
                let mut changed = true;
                for line in commands
                    .lines()
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                {
                    if line == "systemctl daemon-reload" {
                        assert!(changed, "{name}: a reload without a change");
                        changed = false;
                    } else if line.starts_with("systemctl ") {
                        assert!(!changed, "{name}: {line}");
                    } else {
                        changed = true;
                    }
                }
                let reload = commands.find(&reload).unwrap();
                for setting in commands.match_indices(">'/etc/ssh/sshd_config.d/") {
                    let path = commands[setting.0 + 2..].split('\'').next().unwrap();
                    // The plant of the modes writes a file with a comment only, and reloads nothing.
                    assert!(
                        setting.0 < reload || path.ends_with("-perms.conf"),
                        "{name}: {path}"
                    );
                }
            });
        });
    }

    #[test]
    fn a_later_action_replaces_the_check_of_an_earlier_one() {
        let write = |content: &str, mode: &str| Action::WriteFile {
            path: "/etc/a".to_string(),
            content: content.to_string(),
            mode: mode.to_string(),
            owner: "root".to_string(),
            group: "root".to_string(),
        };
        let path = || "/etc/a".to_string();
        let first = write("one", "0600");
        let second = write("two", "0644");
        let line = Action::AppendLine {
            path: path(),
            line: "three".to_string(),
        };
        let chmod = Action::Chmod {
            path: path(),
            mode: "0666".to_string(),
        };
        let remove = Action::Remove { path: path() };
        let sum = sha256(b"two\nthree\n");
        let parts = vec![
            ("p1", vec![&first]),
            ("p2", vec![&second]),
            ("p3", vec![&line, &chmod]),
        ];
        assert_eq!(
            checks(&parts),
            format!(
                "file\tp2\t/etc/a\troot\troot\t{sum}\nline\tp3\t/etc/a\tthree\nmode\tp3\t/etc/a\t0666\n"
            )
        );
        let parts = vec![("p1", vec![&first, &line]), ("p2", vec![&remove])];
        assert_eq!(checks(&parts), "not_exist\tp2\t/etc/a\n");
    }

    /// Three plants write one file before their packages: with the contents A, B and A, the file has A at the end.
    #[test]
    fn a_repeated_write_before_the_packages_is_the_last_one() {
        let write = |content: &str| Action::WriteFile {
            path: "/etc/a".to_string(),
            content: content.to_string(),
            mode: "0644".to_string(),
            owner: "root".to_string(),
            group: "root".to_string(),
        };
        let install = |name: &str| Action::InstallPackage {
            name: name.to_string(),
            version: "1".to_string(),
        };
        let writes = [write("A"), write("B"), write("A")];
        let installs = [install("one"), install("two"), install("three")];
        let actions: Vec<&Action> = writes.iter().chain(&installs).collect();
        let parts = (0..3).map(|i| (["p1", "p2", "p3"][i], vec![&writes[i], &installs[i]]));
        let script = text(parts.collect(), Vec::new(), Role::Clean);
        let machine = Machine::new("repeated", &actions);
        let (ends_well, lines) = machine.run(&script);
        assert_eq!(machine.read("root/etc/a"), "A");
        assert!(ends_well && lines.is_empty(), "{lines:#?}");
    }

    /// The other lines of a planted entry of dpkg are in the entries of other packages too.
    #[test]
    fn the_lines_of_one_plant_must_be_together() {
        let append = |line: &str| Action::AppendLine {
            path: "/etc/status".to_string(),
            line: line.to_string(),
        };
        let actions = [
            "Package: planted",
            "Status: install ok installed",
            "Version: 1",
            "Section: misc",
            "",
        ]
        .map(append);
        let row = checks(&[("p", actions.iter().collect())]);
        assert_eq!(
            row,
            "line\tp\t/etc/status\tPackage: planted\tStatus: install ok installed\tVersion: 1\tSection: misc\n"
        );
        let machine = Machine::new("together", &[]);
        let script = format!("{CHECKS}check_plants <<'PLANTS'\n{row}PLANTS\nmust_end\n");
        let other = "Package: other\nStatus: install ok installed\nVersion: 1\nSection: misc\n\n";
        for (planted, want) in [
            (
                "Package: planted\nStatus: install ok installed\nSection: misc\nVersion: 1\n\n",
                true,
            ),
            (
                "Package: planted\nStatus: deinstall ok config-files\nSection: misc\nVersion: 1\n\n",
                false,
            ),
            ("Package: planted\n\n", false),
            ("", false),
        ] {
            machine.write("root/etc/status", &format!("{other}{planted}{other}"));
            assert_eq!(machine.run(&script).0, want, "{planted}");
        }
    }

    /// A service of a package that fails at its start fails the script. The planted failed unit does not.
    #[test]
    fn a_failed_unit_that_no_plant_wants_fails_the_script() {
        let append = Action::AppendLine {
            path: "/etc/a".to_string(),
            line: "a".to_string(),
        };
        // One plant stops a timer, and another one reads a service.
        let timer = Action::Systemctl {
            verb: Verb::DisableNow,
            unit: "logrotate.timer".to_string(),
        };
        let actions = [&append, &timer];
        let read = vec!["read.service", "/etc/a"];
        let script = text(vec![("p", actions.to_vec())], read, Role::Planted);
        assert!(script.contains("\nmust_no_failed_unit 'logrotate' 'read'\n"));
        let by_timer = "Type=oneshot\nTriggeredBy=a.path a.timer\n";
        let planted = "seawall-range-failed.service loaded failed failed A plant\n";
        let other = "nfsdcld.service loaded failed failed NFSv4 Client Tracking Daemon\n";
        let failed = |unit: &str| format!("{unit} loaded failed failed A program\n{planted}");
        for (failed, unit, show, fails) in [
            (planted.to_string(), None, "", false),
            // systemctl fails.
            ("no answer\n".to_string(), None, "", true),
            (
                format!("{other}{planted}"),
                Some("nfsdcld.service"),
                "Type=forking\nTriggeredBy=\n",
                true,
            ),
            (
                failed("apt-daily.service"),
                Some("apt-daily.service"),
                by_timer,
                false,
            ),
            (
                failed("a.service"),
                Some("a.service"),
                "Type=simple\nTriggeredBy=a.timer\n",
                true,
            ),
            (
                failed("b.service"),
                Some("b.service"),
                "Type=oneshot\nTriggeredBy=\n",
                true,
            ),
            (
                failed("c.service"),
                Some("c.service"),
                "Type=oneshot\nTriggeredBy=c.timer.path\n",
                true,
            ),
            (
                failed("logrotate.service"),
                Some("logrotate.service"),
                by_timer,
                true,
            ),
            (failed("read.service"), Some("read.service"), by_timer, true),
        ] {
            let machine = Machine::new("failed-unit", &actions);
            machine.write("state/failed", &failed);
            if let Some(unit) = unit {
                machine.write(&format!("state/units/{unit}.show"), show);
            }
            let (ends_well, lines) = machine.run(&script);
            let end = match fails {
                true => ", and no plant wants that",
                false => ". A timer starts it and no plant names it, so the script goes on",
            };
            let line = unit.map(|u| format!("plants.sh: the unit {u} failed{end}"));
            assert_eq!(lines, Vec::from_iter(line));
            assert_eq!(ends_well, !fails);
        }
    }

    #[test]
    fn the_marks_go_to_the_console_and_never_end_the_script() {
        let machine = Machine::new("marks", &[]);
        let console = machine.0.path("console");
        let run = |console: &str| {
            let script = format!("set -eu\n{CHECKS}\nstep plant-install\necho end");
            let output = Command::new("sh")
                .args(["-c", &script])
                .env("SEAWALL_RANGE_CONSOLE", console)
                .output()
                .unwrap();
            assert_eq!(output.stdout, b"end\n");
        };
        run("");
        run(&machine.0.path("no/console"));
        assert!(!Path::new(&console).exists());
        run(&console);
        if Path::new("/proc/uptime").exists() {
            assert!(
                machine
                    .read("console")
                    .contains("\nseawall-range: step plant-install ")
            );
        }
        assert!(SECOND_DISK.contains("\nsecond_disk() {"));
    }
}
