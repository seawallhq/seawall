//! `unit` and `active_units`: the output of `systemctl show --no-pager -p <properties>`.
//!
//! systemctl prints one `<property>=<value>` line per property, in an order of its own, and one
//! empty line between two units. So a block is the lines up to an empty line, and its properties
//! are read by their names.

use super::{ParseError, lines};
use crate::facts::LISTED_STATES;

const FORM: ParseError = ParseError("systemctl show printed an unexpected form");
/// The names of the services of `helper/` that a socket starts, without `seawall-`.
const OWN_SERVICES: [&str; 8] = [
    "check",
    "check-root",
    "files",
    "read-ssh",
    "read-firewall",
    "fix-ssh",
    "fix-account",
    "fix-firewall",
];
const NO_SERVICE: ParseError = ParseError("systemctl show listed no active service");

/// The blocks of the output, one per unit, each with one or more lines.
fn blocks(systemctl_show: &str) -> Vec<Vec<&str>> {
    let lines: Vec<&str> = lines(systemctl_show).collect();
    lines
        .split(|line| line.is_empty())
        .filter(|block| !block.is_empty())
        .map(<[&str]>::to_vec)
        .collect()
}

/// The values of the properties `names` of a block, in the order of `names`. A line without `=`
/// and a property of `names` that is missing or repeated are refused. Other properties are
/// skipped.
fn properties<'a, const N: usize>(
    block: &[&'a str],
    names: [&str; N],
) -> Result<[&'a str; N], ParseError> {
    let mut values: [Option<&str>; N] = [None; N];
    for line in block {
        let (name, value) = line.split_once('=').ok_or(FORM)?;
        if let Some(i) = names.iter().position(|n| *n == name)
            && values[i].replace(value).is_some()
        {
            return Err(FORM);
        }
    }
    if values.contains(&None) {
        return Err(FORM);
    }
    Ok(values.map(Option::unwrap_or_default))
}

/// The value, or `-` for an empty one, so that a line keeps its number of fields.
fn or_dash(value: &str) -> &str {
    if value.is_empty() { "-" } else { value }
}

/// The value of `unit` from the properties `LoadState`, `UnitFileState` and `ActiveState` of one
/// unit: `not-found`, or `<unit file state> <active state>`.
///
/// A unit whose file was deleted while it runs has the load state `not-found` and is still active.
/// So `not-found` needs an inactive unit too, and the running unit gives `- active`.
pub fn unit(systemctl_show: &str) -> Result<String, ParseError> {
    let blocks = blocks(systemctl_show);
    let [block] = &blocks[..] else {
        return Err(FORM);
    };
    let [load, file, active] = properties(block, ["LoadState", "UnitFileState", "ActiveState"])?;
    if load == "not-found" && active == "inactive" {
        return Ok("not-found".to_string());
    }
    Ok(format!("{} {active}", or_dash(file)))
}

/// Whether the service is one connection of a socket of Seawall: an instance of one of the services
/// of `helper/`, with the name that systemd gives it. For an `AF_UNIX` socket, that is the number of the
/// connection, the PID and the uid of the client, and since systemd 257 the inode of a pidfd too.
///
/// Such an instance runs while the fact is read, because the read itself comes through one. A
/// comparison of two reads would count the first one as a service that the fix stopped.
fn own_instance(name: &str) -> bool {
    let service = name.strip_prefix("seawall-");
    let parts = service.and_then(|s| s.strip_suffix(".service")?.split_once('@'));
    parts.is_some_and(|(template, instance)| {
        OWN_SERVICES.contains(&template)
            && instance.contains('-')
            && instance
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'-' | b'_'))
    })
}

/// The value of `active_units` from the properties `Id`, `Type`, `ActiveState`, `SubState` and
/// `NRestarts` of the services in the states of `LISTED_STATES`: one line
/// `<name> <type> <active state> <sub-state> <restarts>` per service, sorted by the name.
///
/// A service in another active state changed between systemctl's list and its properties, and is
/// left out. So is a running instance of Seawall's own services ([`own_instance`]). An empty list is
/// refused: `systemd-journald.service` runs on both target distributions, so a list with no service is
/// an output that cannot be used.
pub fn active_units(systemctl_show: &str) -> Result<String, ParseError> {
    let mut units = Vec::new();
    for block in blocks(systemctl_show) {
        let [name, kind, active, sub, restarts] = properties(
            &block,
            ["Id", "Type", "ActiveState", "SubState", "NRestarts"],
        )?;
        if LISTED_STATES.contains(&active) && !(active != "failed" && own_instance(name)) {
            let line = format!("{name} {} {active} {sub} {restarts}", or_dash(kind));
            units.push((name, line));
        }
    }
    if units.is_empty() {
        return Err(NO_SERVICE);
    }
    units.sort();
    let lines: Vec<String> = units.into_iter().map(|(_, line)| line).collect();
    Ok(lines.join("\n"))
}
