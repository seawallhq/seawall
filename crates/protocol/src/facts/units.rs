//! The units of systemd: `active_units` and `unit`.

use super::forms::{COUNT, sorted_lines, split_fields};
use super::{
    ArgForm, Arguments, FactRecord, FieldForm, ItemKey, MAX_LONG_OUTPUT, MAX_OUTPUT, ValueForm,
};
use crate::args::valid_unit_name;
use crate::parse::cgroup::valid_unit;

/// `active_units`: 1 or more lines `<name> <type> <active state> <sub-state> <restarts>`, one per
/// service, sorted by the bytes of the name and with no name twice.
pub(super) const ACTIVE_UNITS: FactRecord = FactRecord {
    name: "active_units",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_services, SERVICE_FIELDS, &[]),
    max_output: MAX_LONG_OUTPUT,
};

/// `unit <unit>`: `not-found`, or `<unit file state> <active state>`. Field 1 is the unit file state,
/// so the read, the unit, keys an item: two units with the same value stay two items, and an
/// exception for one never covers the other.
pub(super) const UNIT: FactRecord = FactRecord {
    name: "unit",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_unit_name)],
        takes: "one unit name",
        refusal: "the unit name is not valid",
        fit: None,
    },
    value: ValueForm {
        fields: UNIT_FIELDS,
        item_key: ItemKey::Read,
        ..ValueForm::one_line(|value| {
            value == "not-found" || split_fields(UNIT_FIELDS, value).is_some()
        })
    },
    max_output: MAX_OUTPUT,
};

/// The unit file states of `systemctl --state=help`. `-` stands for a unit with no unit file,
/// such as a mount that systemd found in the kernel's mount table.
const UNIT_FILE_STATES: [&str; 14] = [
    "enabled",
    "enabled-runtime",
    "linked",
    "linked-runtime",
    "alias",
    "masked",
    "masked-runtime",
    "static",
    "disabled",
    "indirect",
    "generated",
    "transient",
    "bad",
    "-",
];

/// The active states of `systemctl --state=help`.
const ACTIVE_STATES: [&str; 8] = [
    "active",
    "reloading",
    "inactive",
    "failed",
    "activating",
    "deactivating",
    "maintenance",
    "refreshing",
];

/// The active states of the services that `active_units` lists. A service that reloads or
/// refreshes still runs. `deactivating` and `maintenance` are left out with `inactive`: the first
/// service is stopping, and the second is stopped.
pub(crate) const LISTED_STATES: [&str; 5] =
    ["active", "reloading", "refreshing", "activating", "failed"];

/// The service types. `-` stands for a service that runs with no loaded unit file.
const SERVICE_TYPES: [&str; 9] = [
    "simple",
    "exec",
    "forking",
    "oneshot",
    "dbus",
    "notify",
    "notify-reload",
    "idle",
    "-",
];

const UNIT_FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&UNIT_FILE_STATES),
    FieldForm::OneOf(&ACTIVE_STATES),
];

const SERVICE_FIELDS: &[FieldForm] = &[
    // The full name of a service unit.
    FieldForm::Word(|word| word.ends_with(".service") && valid_unit(word)),
    FieldForm::OneOf(&SERVICE_TYPES),
    FieldForm::OneOf(&LISTED_STATES),
    FieldForm::Word(valid_sub_state),
    COUNT,
];

fn valid_services(value: &str) -> bool {
    sorted_lines(value, |line| {
        split_fields(SERVICE_FIELDS, line).map(|f| f[0])
    })
}

/// A sub-state: lower-case words joined by `-`, such as `auto-restart`. The list of sub-states
/// changes with the systemd version, so it is no closed list.
fn valid_sub_state(value: &str) -> bool {
    value
        .split('-')
        .all(|word| !word.is_empty() && word.bytes().all(|c| c.is_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::ActiveUnits,
            Shape {
                max_output: 262_144,
                unset_words: UNSET,
                multi_line: true,
                fields: 5,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::Unit,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 2,
                arguments: 1,
                unknown_id: None,
            },
        );
        takes(Fact::Unit, &["ssh.service"], &["ssh"]);
    }

    #[test]
    fn the_values() {
        prints(
            Fact::Unit,
            &[
                "not-found",
                "enabled active",
                "masked inactive",
                "- active",
                "enabled-runtime refreshing",
            ],
            &[
                "",
                "enabled",
                "not-found inactive",
                "enabled active running",
                "enabled  active",
                "enabled active\n",
                "enabled active\nenabled active",
                "Enabled active",
                "active enabled",
                "enabled unknown",
                "enabled -",
                "not-found\nnot-found",
            ],
        );
        let longest = format!("{}.service simple active running 0", "a".repeat(247));
        let over = format!("a{longest}");
        prints(
            Fact::ActiveUnits,
            &[
                "a.service simple active running 0",
                "a.service - failed failed 0\nb.service notify-reload activating auto-restart 12",
                "getty@tty1.service idle active running 4294967295",
                "a.service notify-reload reloading reload 9",
                "a.service simple refreshing refresh-extensions 0",
                r"x\x2dy:z_1.service oneshot active exited 0",
                // The order is by the bytes of the name.
                "Z.service simple active running 0\na.service simple active running 0",
                longest.as_str(),
            ],
            &[
                "",
                "none",
                "a.service simple active running",
                "a.service simple active running 0 x",
                "a.service simple active running 0\n",
                "a.service  active running 0",
                "a.service simple active running 01",
                "a.service simple active running -1",
                "a.service simple active running 4294967296",
                "a.service simple inactive dead 0",
                "a.service simple deactivating stop 0",
                "a.service simple maintenance cleaning 0",
                "a.service unknown active running 0",
                "a.service simple active Running 0",
                "a.service simple active auto--restart 0",
                "a.service simple active - 0",
                "a.socket simple active running 0",
                ".service simple active running 0",
                "a/b.service simple active running 0",
                "b.service simple active running 0\na.service simple active running 0",
                "a.service simple active running 0\na.service simple active running 1",
                over.as_str(),
            ],
        );
    }

    #[test]
    fn the_fields() {
        has_fields(
            Fact::Unit,
            &[
                (0, "enabled", false),
                (1, "enabled", true),
                (1, "-", true),
                (1, "active", false),
                (1, "not-found", false),
                (2, "active", true),
                (2, "maintenance", true),
                (2, "actve", false),
                (2, "-", false),
                (3, "active", false),
            ],
        );
        has_fields(
            Fact::ActiveUnits,
            &[
                (0, "a.service", false),
                (1, "a.service", true),
                (1, "a.timer", false),
                (2, "oneshot", true),
                (2, "-", true),
                (2, "", false),
                (3, "failed", true),
                (3, "reloading", true),
                (3, "refreshing", true),
                (3, "deactivating", false),
                (3, "maintenance", false),
                // The fact lists no service in this state.
                (3, "inactive", false),
                (4, "auto-restart", true),
                (4, "0", false),
                (5, "0", true),
                (5, "10", true),
                (5, "00", false),
                (5, "", false),
                (6, "0", false),
            ],
        );
    }
}
