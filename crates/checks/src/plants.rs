//! The plants of the test range: `range/plants.toml`, "Range formats" of
//! docs/designs/check_library.md.
//!
//! A plant gives, for one check, the actions that make a range machine show a finding
//! (`planted`) or stay clean (`clean`), and the value that each read of the check gives on each
//! kind of machine (`values`). A plant with `variant` is a second planted form of its check,
//! used instead of the base plant on a planted machine when the variant is asked for. A plant
//! with `not_on_range` has values only: the range cannot plant it, for the reason given.
//! [`Plants::parse`] checks the file against a [`Library`], and [`Plants::actions`] gives the
//! actions of one machine, which `seawall-library plants` writes as a shell script.

use std::fmt;

use protocol::args::{
    valid_account_name, valid_distribution, valid_module_name, valid_package_name,
    valid_sysctl_key, valid_unit_name,
};
use protocol::debver::valid_debian_version;
use protocol::facts::Fact;
use serde::Deserialize;

use crate::format::one_line;
use crate::library::{Check, Library, ReadKey};

/// The actions of the closed list of "Range formats" that the loader does not build yet. Each
/// is refused with "not built yet".
const NOT_BUILT: [&str; 5] = [
    "chown",
    "boot_kernel",
    "create_files",
    "move_aside",
    "crash_unit",
];

/// The folders that `second_disk` mounts, and the options that it can add.
const DISK_FOLDERS: [&str; 6] = [
    "/home",
    "/tmp",
    "/var",
    "/var/log",
    "/var/log/audit",
    "/var/tmp",
];
const DISK_OPTIONS: [&str; 3] = ["nodev", "noexec", "nosuid"];

/// The files that `set_field` changes, each with the number of its fields. Field 1 of each is the
/// name of the entry.
const FIELD_FILES: [(&str, usize); 3] = [("/etc/passwd", 7), ("/etc/shadow", 9), ("/etc/group", 4)];

/// Whether the action writes an account file itself, so that an odd entry can be in it. `useradd`
/// makes a normal account.
fn writes_an_account_file(action: &Action) -> bool {
    match action {
        Action::WriteFile { path, .. }
        | Action::AppendLine { path, .. }
        | Action::SetField { path, .. } => FIELD_FILES.iter().any(|(file, _)| file == path),
        _ => false,
    }
}

/// The lowest and highest uid of an account that `useradd` plants.
const UIDS: std::ops::RangeInclusive<u32> = 1000..=59_999;

/// Why `range/plants.toml` or a selection of its plants was refused. The message names the
/// plant's check id and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlantError(String);

impl PlantError {
    /// The message.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PlantError {}

/// The role of a range machine: what its plant script does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// No action: the machine stays as its image and the base provisioning leave it.
    Default,
    /// The `clean` actions of every base plant.
    Clean,
    /// The `planted` actions of every base plant, or of a variant's plant instead.
    Planted,
}

impl Role {
    /// The role of this name: `default`, `clean` or `planted`.
    pub fn from_name(name: &str) -> Option<Role> {
        match name {
            "default" => Some(Role::Default),
            "clean" => Some(Role::Clean),
            "planted" => Some(Role::Planted),
            _ => None,
        }
    }

    /// The name of the role.
    pub fn name(self) -> &'static str {
        match self {
            Role::Default => "default",
            Role::Clean => "clean",
            Role::Planted => "planted",
        }
    }
}

/// The verb of a `systemctl` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// `enable-now`: `systemctl enable --now`.
    EnableNow,
    /// `disable`: `systemctl disable`, which leaves a running unit running.
    Disable,
    /// `disable-now`: `systemctl disable --now`, which stops the unit too.
    DisableNow,
    /// `try-reload-or-restart`: `systemctl try-reload-or-restart`.
    TryReloadOrRestart,
    /// `mask-now`: `systemctl mask --now`.
    MaskNow,
    /// `unmask`: `systemctl unmask`. It starts nothing.
    Unmask,
}

impl Verb {
    /// The name of the verb in `range/plants.toml`.
    pub fn name(self) -> &'static str {
        match self {
            Verb::EnableNow => "enable-now",
            Verb::Disable => "disable",
            Verb::DisableNow => "disable-now",
            Verb::TryReloadOrRestart => "try-reload-or-restart",
            Verb::MaskNow => "mask-now",
            Verb::Unmask => "unmask",
        }
    }
}

/// The password of a `useradd` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Password {
    /// No password: the account reads `unlocked`.
    Empty,
}

/// One action of a plant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Writes a file whole, after the missing folders above it (mode 0755).
    WriteFile {
        /// The absolute path.
        path: String,
        /// The content, written as it is.
        content: String,
        /// Four octal digits, such as `0644`.
        mode: String,
        /// The owner.
        owner: String,
        /// The group.
        group: String,
    },
    /// Appends one line and a line feed to a file.
    AppendLine {
        /// The absolute path.
        path: String,
        /// The line, with no line feed in it.
        line: String,
    },
    /// Sets the mode of a file or folder that exists.
    Chmod {
        /// The absolute path.
        path: String,
        /// Four octal digits, such as `0777`.
        mode: String,
    },
    /// Changes one field of each entry of a name in `/etc/passwd`, `/etc/shadow` or `/etc/group`.
    /// The file keeps its owner and mode. A name with no entry stops the plant script.
    SetField {
        /// The file.
        path: String,
        /// The account or the group, field 1 of the entry.
        name: String,
        /// The number of the field, from 2.
        field: usize,
        /// The new value, which can be empty.
        value: String,
    },
    /// Removes a file, when it is there.
    Remove {
        /// The absolute path.
        path: String,
    },
    /// Sets the running value of a kernel setting and reads it back. A value that the kernel does
    /// not take stops the plant script.
    Sysctl {
        /// The key, such as `net.ipv4.ip_forward`.
        key: String,
        /// The value on one line, as `sysctl -n` prints it but with one space between two numbers.
        value: String,
    },
    /// Loads a kernel module. A module that the kernel does not have stops the plant script.
    Modprobe {
        /// The module, such as `usb-storage`.
        module: String,
    },
    /// Runs the verb on the unit, after `systemctl daemon-reload` when anything changed since the last
    /// one. Of several `try-reload-or-restart` of one unit, only the last runs ("The order" in
    /// `crates/library-tool/README.md`).
    Systemctl {
        /// The verb.
        verb: Verb,
        /// The unit.
        unit: String,
    },
    /// Copies a folder to the second disk of the machine and mounts the copy at its place, now and at
    /// each boot, with a line of `/etc/fstab`. A second action with the same options changes nothing.
    SecondDisk {
        /// The folder.
        folder: String,
        /// `nodev`, `noexec` and `nosuid`, or a part of them.
        options: Vec<String>,
    },
    /// Adds an account with a home folder.
    Useradd {
        /// The account name.
        name: String,
        /// The uid, from 1000 to 59999.
        uid: u32,
        /// The absolute path of the login shell.
        shell: String,
        /// The password.
        password: Password,
    },
    /// Adds a group with no members.
    Groupadd {
        /// The group name.
        name: String,
    },
    /// Installs one version of a package from the machine's apt sources and holds it.
    InstallPackage {
        /// The package name.
        name: String,
        /// The Debian version.
        version: String,
    },
    /// Removes a package and its configuration files. A package that is not installed stays so.
    RemovePackage {
        /// The package name.
        name: String,
    },
}

/// The values of one read of a plant's check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlantValue {
    /// The read.
    pub key: ReadKey,
    /// The value on a planted machine. `None` only in a variant's plant: the read fails there.
    pub planted: Option<String>,
    /// The value on a clean machine. `None` in a variant's plant.
    pub clean: Option<String>,
}

/// One `[[plant]]` of `range/plants.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plant {
    check: String,
    distributions: Vec<String>,
    variant: Option<String>,
    planted: Vec<Action>,
    clean: Vec<Action>,
    values: Vec<PlantValue>,
    not_on_range: Option<String>,
}

impl Plant {
    /// The id of the check.
    pub fn check(&self) -> &str {
        &self.check
    }

    /// The releases of the plant: those it lists, or else every release that its check lists. The
    /// plant of a check with a pattern always lists its own.
    pub fn distributions(&self) -> &[String] {
        &self.distributions
    }

    /// The name of the variant, or `None` for a base plant.
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// The actions of a planted machine.
    pub fn planted(&self) -> &[Action] {
        &self.planted
    }

    /// The actions of a clean machine.
    pub fn clean(&self) -> &[Action] {
        &self.clean
    }

    /// One value per read of the check, in the order of the file.
    pub fn values(&self) -> &[PlantValue] {
        &self.values
    }

    /// Why the range cannot plant the check, or `None` when it does.
    pub fn not_on_range(&self) -> Option<&str> {
        self.not_on_range.as_deref()
    }

    fn lists(&self, distribution: &str) -> bool {
        self.distributions.iter().any(|d| d == distribution)
    }
}

/// The plants of `range/plants.toml`, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plants {
    plants: Vec<Plant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    plant: Vec<RawPlant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlant {
    check: String,
    distributions: Option<Vec<String>>,
    variant: Option<String>,
    planted: Option<Vec<toml::Table>>,
    clean: Option<Vec<toml::Table>>,
    values: Vec<RawValue>,
    not_on_range: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawValue {
    fact: String,
    argument: Option<String>,
    planted_value: Option<String>,
    clean_value: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWriteFile {
    path: String,
    content: String,
    mode: String,
    owner: String,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppendLine {
    path: String,
    line: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChmod {
    path: String,
    mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetField {
    path: String,
    name: String,
    field: usize,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroupadd {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRemove {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSysctl {
    key: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModprobe {
    module: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSystemctl {
    verb: String,
    unit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecondDisk {
    folder: String,
    options: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUseradd {
    name: String,
    uid: u32,
    shell: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInstallPackage {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRemovePackage {
    name: String,
}

/// Where a refusal is: the plant's check id and variant.
struct At<'a> {
    check: &'a str,
    variant: Option<&'a str>,
}

impl At<'_> {
    fn key(&self, key: &str, detail: impl fmt::Display) -> PlantError {
        match self.variant {
            Some(v) => PlantError(format!("{} (variant {v}): {key}: {detail}", self.check)),
            None => PlantError(format!("{}: {key}: {detail}", self.check)),
        }
    }
}

/// A variant name: `^[a-z][a-z0-9-]{0,30}$`.
fn valid_variant(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 31
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// An absolute path with no `..` part and no control character.
fn valid_path(s: &str) -> bool {
    s.starts_with('/') && !s.split('/').any(|p| p == "..") && !s.chars().any(char::is_control)
}

/// The path of a file or folder: a valid path that is not `/` and does not end in `/`.
fn valid_file_path(s: &str) -> bool {
    valid_path(s) && !s.ends_with('/')
}

/// A mode: four octal digits.
fn valid_mode(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|c| (b'0'..=b'7').contains(&c))
}

impl Plants {
    /// Loads the text of `range/plants.toml` and checks it against the library.
    pub fn parse(text: &str, library: &Library) -> Result<Plants, PlantError> {
        let raw: RawFile = toml::from_str(text).map_err(|e| PlantError(e.to_string()))?;
        let mut plants: Vec<Plant> = Vec::new();
        for raw in raw.plant {
            let plant = parse_plant(raw, library)?;
            for distribution in &plant.distributions {
                if plants.iter().any(|p| {
                    p.check == plant.check && p.variant == plant.variant && p.lists(distribution)
                }) {
                    let at = At {
                        check: &plant.check,
                        variant: plant.variant.as_deref(),
                    };
                    return Err(at.key(
                        "distributions",
                        format_args!("another plant of the check lists {distribution:?}"),
                    ));
                }
            }
            plants.push(plant);
        }
        Ok(Plants { plants })
    }

    /// Every plant, in file order.
    pub fn plants(&self) -> &[Plant] {
        &self.plants
    }

    /// The plants of a machine of this role and distribution, each with the actions it runs
    /// there, in the order the script runs them. `default` runs none. `clean` runs the clean
    /// actions of every base plant that lists the distribution, in file order. `planted` runs
    /// their planted actions. With a variant, the variant's plants replace the base plants of
    /// their checks. They come before the first base plant that writes an entry of an account file,
    /// because an odd entry can stop the scripts of a package that the variant installs. Without
    /// such a plant, they come last. A variant on a machine that is not planted, a variant that no plant of
    /// the distribution has, and a distribution that no plant lists are refused. A `default`
    /// machine without a variant runs no action on any distribution, so it is never refused.
    pub fn selected(
        &self,
        role: Role,
        distribution: &str,
        variant: Option<&str>,
    ) -> Result<Vec<(&Plant, &[Action])>, PlantError> {
        if let Some(v) = variant
            && role != Role::Planted
        {
            return Err(PlantError(format!(
                "the variant {v} needs a planted machine, not a {} one",
                role.name()
            )));
        }
        if role == Role::Default {
            return Ok(Vec::new());
        }
        if !self.plants.iter().any(|p| p.lists(distribution)) {
            return Err(PlantError(format!(
                "no plant lists the distribution {distribution:?}"
            )));
        }
        let base =
            |p: &&Plant| p.variant.is_none() && p.not_on_range.is_none() && p.lists(distribution);
        let variants: Vec<&Plant> = match variant {
            None => Vec::new(),
            Some(v) => {
                let found: Vec<&Plant> = self
                    .plants
                    .iter()
                    .filter(|p| p.variant.as_deref() == Some(v) && p.lists(distribution))
                    .collect();
                if found.is_empty() {
                    return Err(PlantError(format!(
                        "no plant of the distribution {distribution:?} has the variant {v}"
                    )));
                }
                found
            }
        };
        Ok(match role {
            Role::Default => Vec::new(),
            Role::Clean => self
                .plants
                .iter()
                .filter(base)
                .map(|p| (p, p.clean.as_slice()))
                .collect(),
            Role::Planted => {
                let mut plants: Vec<&Plant> = self
                    .plants
                    .iter()
                    .filter(base)
                    .filter(|p| !variants.iter().any(|v| v.check == p.check))
                    .collect();
                let at = plants
                    .iter()
                    .position(|p| p.planted.iter().any(writes_an_account_file))
                    .unwrap_or(plants.len());
                plants.splice(at..at, variants);
                plants
                    .into_iter()
                    .map(|p| (p, p.planted.as_slice()))
                    .collect()
            }
        })
    }

    /// The actions of a machine of this role and distribution, in the order of
    /// [`Plants::selected`].
    pub fn actions(
        &self,
        role: Role,
        distribution: &str,
        variant: Option<&str>,
    ) -> Result<Vec<&Action>, PlantError> {
        Ok(self
            .selected(role, distribution, variant)?
            .into_iter()
            .flat_map(|(_, actions)| actions)
            .collect())
    }
}

fn parse_plant(raw: RawPlant, library: &Library) -> Result<Plant, PlantError> {
    let at = At {
        check: &raw.check,
        variant: raw.variant.as_deref(),
    };
    let check: &Check = library
        .check(&raw.check)
        .ok_or_else(|| at.key("check", "not a check of the library"))?;
    if let Some(variant) = &raw.variant
        && !valid_variant(variant)
    {
        return Err(at.key("variant", "does not match ^[a-z][a-z0-9-]{0,30}$"));
    }
    let distributions = match raw.distributions {
        // The library does not know which releases of a pattern the range has.
        None if !check.names_exact_releases() => {
            return Err(at.key(
                "distributions",
                "missing: the check runs on every release of an id, so its plant lists the releases",
            ));
        }
        None => check.distributions().to_vec(),
        Some(list) => {
            if list.is_empty() {
                return Err(at.key("distributions", "needs one or more values"));
            }
            for (i, d) in list.iter().enumerate() {
                if !valid_distribution(d) {
                    return Err(at.key("distributions", format_args!("{d:?} is not one release")));
                }
                if !check.runs_on(d) {
                    return Err(at.key(
                        "distributions",
                        format_args!("the check does not run on {d:?}"),
                    ));
                }
                if list[..i].contains(d) {
                    return Err(at.key("distributions", format_args!("{d:?} is repeated")));
                }
            }
            list
        }
    };
    if let Some(reason) = &raw.not_on_range {
        if reason.trim().is_empty() {
            return Err(at.key("not_on_range", "needs a reason"));
        }
        if raw.variant.is_some() {
            return Err(at.key("variant", "a not_on_range plant has no variant"));
        }
        if raw.planted.is_some() || raw.clean.is_some() {
            return Err(at.key(
                if raw.planted.is_some() {
                    "planted"
                } else {
                    "clean"
                },
                "a not_on_range plant has no actions",
            ));
        }
    }
    if raw.variant.is_some() && raw.clean.is_some() {
        return Err(at.key("clean", "a variant's plant has no clean actions"));
    }
    let actions = |key: &str, list: Option<Vec<toml::Table>>| -> Result<Vec<Action>, PlantError> {
        list.unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(i, table)| parse_action(&at, &format!("{key}[{i}]"), table))
            .collect()
    };
    let planted = actions("planted", raw.planted)?;
    let clean = actions("clean", raw.clean)?;
    let values = parse_values(&at, check, raw.variant.is_some(), raw.values)?;
    if raw.variant.is_none() && raw.not_on_range.is_none() && planted.is_empty() {
        return Err(at.key(
            "planted",
            "a plant without not_on_range needs one or more actions",
        ));
    }
    Ok(Plant {
        check: raw.check,
        distributions,
        variant: raw.variant,
        planted,
        clean,
        values,
        not_on_range: raw.not_on_range,
    })
}

fn parse_values(
    at: &At<'_>,
    check: &Check,
    variant: bool,
    raw: Vec<RawValue>,
) -> Result<Vec<PlantValue>, PlantError> {
    let reads = check.needed_reads();
    let mut values: Vec<PlantValue> = Vec::new();
    for (i, raw) in raw.into_iter().enumerate() {
        let key = format!("values[{i}]");
        let fact = Fact::from_name(&raw.fact).ok_or_else(|| {
            at.key(
                &format!("{key}.fact"),
                format_args!("unknown fact {:?}", raw.fact),
            )
        })?;
        let words: Vec<String> = raw
            .argument
            .as_deref()
            .map(|a| a.split(' ').map(str::to_string).collect())
            .unwrap_or_default();
        let read = ReadKey { fact, words };
        let name = match &raw.argument {
            Some(a) => format!("{} {a}", raw.fact),
            None => raw.fact.clone(),
        };
        if !reads.contains(&read) {
            return Err(at.key(&key, format_args!("{name} is not a read of the check")));
        }
        if values.iter().any(|v| v.key == read) {
            return Err(at.key(&key, format_args!("{name} is repeated")));
        }
        let checked = |which: &str, value: Option<String>| match value {
            Some(v) if !fact.can_print(&v) => Err(at.key(
                &format!("{key}.{which}"),
                format_args!("{} cannot print {v:?}", fact.name()),
            )),
            other => Ok(other),
        };
        let planted = checked("planted_value", raw.planted_value)?;
        let clean = checked("clean_value", raw.clean_value)?;
        if variant && clean.is_some() {
            return Err(at.key(
                &format!("{key}.clean_value"),
                "a variant's plant has no clean value",
            ));
        }
        if !variant && planted.is_none() {
            return Err(at.key(&format!("{key}.planted_value"), "missing"));
        }
        if !variant && clean.is_none() {
            return Err(at.key(&format!("{key}.clean_value"), "missing"));
        }
        values.push(PlantValue {
            key: read,
            planted,
            clean,
        });
    }
    if let Some(read) = reads.iter().find(|r| !values.iter().any(|v| &v.key == *r)) {
        let name = std::iter::once(read.fact.name().to_string())
            .chain(read.words.iter().cloned())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(at.key("values", format_args!("no value of the read {name}")));
    }
    Ok(values)
}

fn parse_action(at: &At<'_>, key: &str, mut table: toml::Table) -> Result<Action, PlantError> {
    let name = match table.remove("action") {
        Some(toml::Value::String(name)) => name,
        Some(_) => return Err(at.key(&format!("{key}.action"), "is not a string")),
        None => return Err(at.key(&format!("{key}.action"), "missing")),
    };
    if NOT_BUILT.contains(&name.as_str()) {
        return Err(at.key(
            &format!("{key}.action"),
            format_args!("{name} is not built yet"),
        ));
    }
    fn fields<T: for<'de> Deserialize<'de>>(
        at: &At<'_>,
        key: &str,
        table: toml::Table,
    ) -> Result<T, PlantError> {
        table
            .try_into()
            .map_err(|e| at.key(key, e.to_string().trim_end()))
    }
    let refused = |field: &str, detail: &str| Err(at.key(&format!("{key}.{field}"), detail));
    let path_rule = "needs an absolute path with no .. part and no control character";
    let file_rule =
        "needs an absolute path with no .. part, no control character and no / at the end";
    match name.as_str() {
        "write_file" => {
            let f: RawWriteFile = fields(at, key, table)?;
            if !valid_file_path(&f.path) {
                return refused("path", file_rule);
            }
            if f.content.contains('\0') {
                return refused("content", "has a NUL character");
            }
            if !valid_mode(&f.mode) {
                return refused("mode", "needs four octal digits");
            }
            if !valid_account_name(&f.owner) {
                return refused("owner", "does not match ^[a-z_][a-z0-9_-]{0,31}$");
            }
            if !valid_account_name(&f.group) {
                return refused("group", "does not match ^[a-z_][a-z0-9_-]{0,31}$");
            }
            Ok(Action::WriteFile {
                path: f.path,
                content: f.content,
                mode: f.mode,
                owner: f.owner,
                group: f.group,
            })
        }
        "append_line" => {
            let f: RawAppendLine = fields(at, key, table)?;
            if !valid_file_path(&f.path) {
                return refused("path", file_rule);
            }
            if f.line.chars().any(char::is_control) {
                return refused("line", "has a line feed or another control character");
            }
            Ok(Action::AppendLine {
                path: f.path,
                line: f.line,
            })
        }
        "chmod" => {
            let f: RawChmod = fields(at, key, table)?;
            if !valid_file_path(&f.path) {
                return refused("path", file_rule);
            }
            if !valid_mode(&f.mode) {
                return refused("mode", "needs four octal digits");
            }
            Ok(Action::Chmod {
                path: f.path,
                mode: f.mode,
            })
        }
        "set_field" => {
            let f: RawSetField = fields(at, key, table)?;
            let Some((_, count)) = FIELD_FILES.iter().find(|(path, _)| *path == f.path) else {
                return refused("path", "is not /etc/passwd, /etc/shadow or /etc/group");
            };
            if !valid_account_name(&f.name) {
                return refused("name", "does not match ^[a-z_][a-z0-9_-]{0,31}$");
            }
            if !(2..=*count).contains(&f.field) {
                return refused("field", &format!("needs a field from 2 to {count}"));
            }
            // awk reads a backslash in the value as an escape.
            if f.value.contains([':', '\\']) || f.value.chars().any(char::is_control) {
                return refused("value", "has a colon, a backslash or a control character");
            }
            Ok(Action::SetField {
                path: f.path,
                name: f.name,
                field: f.field,
                value: f.value,
            })
        }
        "groupadd" => {
            let f: RawGroupadd = fields(at, key, table)?;
            if !valid_account_name(&f.name) {
                return refused("name", "does not match ^[a-z_][a-z0-9_-]{0,31}$");
            }
            Ok(Action::Groupadd { name: f.name })
        }
        "remove" => {
            let f: RawRemove = fields(at, key, table)?;
            if !valid_file_path(&f.path) {
                return refused("path", file_rule);
            }
            Ok(Action::Remove { path: f.path })
        }
        "sysctl" => {
            let f: RawSysctl = fields(at, key, table)?;
            if !valid_sysctl_key(&f.key) {
                return refused("key", "is not a kernel setting");
            }
            if !one_line(&f.value, 100) {
                return refused(
                    "value",
                    "needs one line of 1 to 100 characters with no blank at either end",
                );
            }
            Ok(Action::Sysctl {
                key: f.key,
                value: f.value,
            })
        }
        "modprobe" => {
            let f: RawModprobe = fields(at, key, table)?;
            if !valid_module_name(&f.module) {
                return refused("module", "is not a module name");
            }
            Ok(Action::Modprobe { module: f.module })
        }
        "systemctl" => {
            let f: RawSystemctl = fields(at, key, table)?;
            let verb = match f.verb.as_str() {
                "enable-now" => Verb::EnableNow,
                "disable" => Verb::Disable,
                "disable-now" => Verb::DisableNow,
                "try-reload-or-restart" => Verb::TryReloadOrRestart,
                "mask-now" => Verb::MaskNow,
                "unmask" => Verb::Unmask,
                _ => {
                    return refused(
                        "verb",
                        "is not enable-now, disable, disable-now, try-reload-or-restart, mask-now or unmask",
                    );
                }
            };
            if !valid_unit_name(&f.unit) {
                return refused("unit", "is not a unit name");
            }
            Ok(Action::Systemctl { verb, unit: f.unit })
        }
        "second_disk" => {
            let f: RawSecondDisk = fields(at, key, table)?;
            if !DISK_FOLDERS.contains(&f.folder.as_str()) {
                return refused("folder", "is not a folder that the second disk can hold");
            }
            for (i, option) in f.options.iter().enumerate() {
                if !DISK_OPTIONS.contains(&option.as_str()) {
                    return refused("options", "has a word that is not nodev, noexec or nosuid");
                }
                if f.options[..i].contains(option) {
                    return refused("options", "has a word twice");
                }
            }
            Ok(Action::SecondDisk {
                folder: f.folder,
                options: f.options,
            })
        }
        "useradd" => {
            let f: RawUseradd = fields(at, key, table)?;
            if !valid_account_name(&f.name) {
                return refused("name", "does not match ^[a-z_][a-z0-9_-]{0,31}$");
            }
            if !UIDS.contains(&f.uid) {
                return refused("uid", "needs a uid from 1000 to 59999");
            }
            if !valid_path(&f.shell) {
                return refused("shell", path_rule);
            }
            let password = match f.password.as_str() {
                "empty" => Password::Empty,
                "locked" => return refused("password", "locked is not built yet"),
                _ => return refused("password", "is not empty or locked"),
            };
            Ok(Action::Useradd {
                name: f.name,
                uid: f.uid,
                shell: f.shell,
                password,
            })
        }
        "install_package" => {
            let f: RawInstallPackage = fields(at, key, table)?;
            if !valid_package_name(&f.name) {
                return refused("name", "is not a package name");
            }
            if !valid_debian_version(&f.version) {
                return refused("version", "is not a Debian version");
            }
            Ok(Action::InstallPackage {
                name: f.name,
                version: f.version,
            })
        }
        "remove_package" => {
            let f: RawRemovePackage = fields(at, key, table)?;
            if !valid_package_name(&f.name) {
                return refused("name", "is not a package name");
            }
            Ok(Action::RemovePackage { name: f.name })
        }
        _ => Err(at.key(
            &format!("{key}.action"),
            format_args!("unknown action {name:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        for ok in ["a", "dpkg-unreadable", &format!("a{}", "b".repeat(30))] {
            assert!(valid_variant(ok), "{ok:?}");
        }
        for bad in ["", "1a", "A", "a_b", &format!("a{}", "b".repeat(31))] {
            assert!(!valid_variant(bad), "{bad:?}");
        }
        for ok in ["/etc/x", "/var/lib/dpkg/status", "/a..b"] {
            assert!(valid_path(ok), "{ok:?}");
        }
        for bad in ["etc/x", "/etc/../x", "/..", "/a\nb", ""] {
            assert!(!valid_path(bad), "{bad:?}");
            assert!(!valid_file_path(bad), "{bad:?}");
        }
        assert!(valid_file_path("/etc/x") && valid_file_path("/var/lib/dpkg/status"));
        for bad in ["/", "/etc/x/", "/etc/"] {
            assert!(valid_path(bad), "{bad:?}");
            assert!(!valid_file_path(bad), "{bad:?}");
        }
        for ok in [
            "ssh.service",
            "a@b.socket",
            "x.timer",
            "-.mount",
            "a:b.path",
            "ssh.target",
        ] {
            assert!(valid_unit_name(ok), "{ok:?}");
        }
        let long = format!("{}.service", "a".repeat(129));
        for bad in [
            ".service",
            "ssh",
            "ssh.slice",
            "a b.service",
            "getty@.service",
            long.as_str(),
        ] {
            assert!(!valid_unit_name(bad), "{bad:?}");
        }
        assert!(valid_mode("0644") && valid_mode("4755"));
        assert!(!valid_mode("644") && !valid_mode("0648") && !valid_mode("00644"));
    }
}
