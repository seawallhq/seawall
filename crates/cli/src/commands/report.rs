//! `report`: asks the gateway for the current state of each target, from its latest complete run
//! of `check` with the profile that the scope file gives it: counts by exposure and area, and the findings by rank.

use std::path::Path;
use std::time::Duration;

use checks::LeftOut;
use serde_json::{Map, Value};

use crate::commands::status::{WITHOUT_RULE, without_rule_text};
use crate::gateway::{
    Limits, ask_map, check_list, refusal, request, response_fingerprint, str_of, string_or_null,
    with_reason,
};
use crate::output::Outcome;

/// The gateway reads the whole record for the answer.
const REPORT_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: 16 * 1024 * 1024,
    timeout_hint: "The gateway can still be reading the record",
};

/// The states of a check line, in the order of the text lines.
const STATES: [&str; 4] = ["clean", "finding", "check_failed", "not_checked"];

/// The exposures in the order of their ranks. Any other name comes after them.
const EXPOSURES: [&str; 4] = [
    "initial-access",
    "privilege-escalation",
    "detection",
    "hardening",
];

/// `report [--target <name>]`: one `report` request to the gateway. It prints the lines of each
/// target and exits with the answer's `exit`.
pub(crate) fn report(socket: &Path, target: Option<&str>) -> Outcome {
    let fields = target.map(|name| ("target", Value::from(name)));
    let request = request("report", fields.into_iter().collect());
    let response = match ask_map(socket, request, &REPORT_LIMITS) {
        Ok(response) => response,
        Err(outcome) => return outcome,
    };
    if let Some(outcome) = refusal(&response, "report") {
        return outcome;
    }
    if let Err(detail) = check_form(&response) {
        return Outcome::failure("bad_response", detail, None);
    }
    let targets = response.get("targets").and_then(Value::as_array);
    let lines = targets.into_iter().flatten().flat_map(lines_of).collect();
    let code = u8::from(response.get("exit").and_then(Value::as_u64) != Some(0));
    Outcome {
        lines,
        error_text: None,
        fingerprint: response_fingerprint(&response),
        code,
        json: response,
    }
}

/// Checks the form of an accepted answer: `exit` 0 or 1 and the `targets` array.
fn check_form(map: &Map<String, Value>) -> Result<(), String> {
    if !matches!(map.get("exit").and_then(Value::as_u64), Some(0 | 1)) {
        return Err("the report has no exit 0 or 1".into());
    }
    check_list(map, "targets", check_target)
}

/// Checks one target: a string `target`, a string or null `profile`, `corr` and `time`,
/// `no_checks` null or an object with a string `state`, the counts of `by_area` and
/// `by_exposure`, `findings` with a string `check` and the numbers `rank` and `items`, and, when
/// there, the number `checks_without_rule` and the list `left_out`, each entry with a string `check` and
/// the form of [`LeftOut::answer`].
fn check_target(item: &Value) -> Result<(), String> {
    let bad = |what: &str| Err(format!("a target of the report has no valid {what}"));
    let Some(map) = item.as_object() else {
        return Err("a target of the report is not an object".into());
    };
    if !map.get("target").is_some_and(Value::is_string) {
        return bad("target");
    }
    for key in ["profile", "corr", "time"] {
        if !string_or_null(map, key) {
            return bad(key);
        }
    }
    match map.get("no_checks") {
        Some(Value::Null) => {}
        Some(Value::Object(none))
            if none.get("state").is_some_and(Value::is_string)
                && string_or_null(none, "reason") => {}
        _ => return bad("no_checks"),
    }
    for key in ["by_area", "by_exposure"] {
        let valid = map.get(key).and_then(Value::as_object).is_some_and(|m| {
            m.values()
                .all(|counts| STATES.iter().all(|s| counts[*s].is_u64()))
        });
        if !valid {
            return bad(key);
        }
    }
    let valid = map
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|f| {
            f.iter()
                .all(|f| f["check"].is_string() && f["rank"].is_u64() && f["items"].is_u64())
        });
    if !valid {
        return bad("findings");
    }
    if map.get(WITHOUT_RULE).is_some_and(|n| !n.is_u64()) {
        return bad(WITHOUT_RULE);
    }
    let of_left_out = |entry: &Value| {
        entry.get("check").is_some_and(Value::is_string) && LeftOut::of_answer(entry).is_some()
    };
    let valid = |list: &Value| {
        list.as_array()
            .is_some_and(|list| list.iter().all(of_left_out))
    };
    if !map.get("left_out").is_none_or(valid) {
        return bad("left_out");
    }
    Ok(())
}

/// The four counts of these groups, added up: `clean=<n> finding=<n> check_failed=<n>
/// not_checked=<n>`.
fn counts_text<'a>(groups: impl Iterator<Item = &'a Value> + Clone) -> String {
    STATES
        .map(|state| {
            let sum: u64 = groups.clone().filter_map(|g| g[state].as_u64()).sum();
            format!("{state}={sum}")
        })
        .join(" ")
}

/// The text lines of one target: the target line, the number of checks with no rule for its release
/// when it has one, its findings, its clean checks whose scan left out folders, its exposures by rank and its areas by name.
fn lines_of(item: &Value) -> Vec<String> {
    let name = str_of(item.get("target"));
    let or_dash = |key: &str| item[key].as_str().unwrap_or("-");
    let (profile, time) = (or_dash("profile"), or_dash("time"));
    let groups = |key: &str| {
        let map = item[key].as_object();
        map.into_iter()
            .flatten()
            .collect::<Vec<(&String, &Value)>>()
    };
    let areas = groups("by_area");
    let state = match &item["no_checks"] {
        Value::Null => counts_text(areas.iter().map(|(_, c)| *c)),
        none => with_reason(str_of(none.get("state")).to_string(), none),
    };
    let mut lines = vec![format!("{name} {profile} {state} time={time}")];
    let without_rule = item[WITHOUT_RULE].as_u64();
    lines.extend(without_rule.map(|number| without_rule_text(name, number)));
    for finding in item["findings"].as_array().into_iter().flatten() {
        lines.push(format!(
            "{name} {} rank={} items={}",
            str_of(finding.get("check")),
            finding["rank"],
            finding["items"]
        ));
    }
    for entry in item["left_out"].as_array().into_iter().flatten() {
        let left_out = LeftOut::of_answer(entry).unwrap_or_default().after_clean();
        lines.push(format!(
            "{name} {} clean{left_out}",
            str_of(entry.get("check"))
        ));
    }
    let mut exposures = groups("by_exposure");
    // The sort is stable, so names outside the list stay sorted by name.
    exposures.sort_by_key(|(e, _)| {
        EXPOSURES
            .iter()
            .position(|known| known == e)
            .unwrap_or(EXPOSURES.len())
    });
    for (kind, groups) in [("exposure", exposures), ("area", areas)] {
        for (group, counts) in groups {
            let counts = counts_text(std::iter::once(counts));
            lines.push(format!("{name} {kind} {group} {counts}"));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn counts(clean: u64, finding: u64) -> Value {
        json!({"clean": clean, "finding": finding, "check_failed": 0, "not_checked": 0})
    }

    fn answer() -> Value {
        json!({
            "ok": true,
            "exit": 1,
            "targets": [{
                "target": "web-1",
                "profile": "strict",
                "corr": "r1",
                "time": "2026-12-18T00:00:00Z",
                "no_checks": null,
                "by_area": {"accounts": counts(1, 0), "ssh": counts(2, 1)},
                "by_exposure": {
                    "detection": counts(1, 0),
                    "initial-access": counts(1, 0),
                    "privilege-escalation": counts(1, 0),
                    "unknown": counts(0, 1),
                },
                "findings": [{"check": "old-check", "rank": 5, "items": 2}],
            }],
        })
    }

    #[test]
    fn the_lines_of_a_target() {
        assert_eq!(
            lines_of(&answer()["targets"][0]),
            [
                "web-1 strict clean=3 finding=1 check_failed=0 not_checked=0 time=2026-12-18T00:00:00Z",
                "web-1 old-check rank=5 items=2",
                "web-1 exposure initial-access clean=1 finding=0 check_failed=0 not_checked=0",
                "web-1 exposure privilege-escalation clean=1 finding=0 check_failed=0 not_checked=0",
                "web-1 exposure detection clean=1 finding=0 check_failed=0 not_checked=0",
                "web-1 exposure unknown clean=0 finding=1 check_failed=0 not_checked=0",
                "web-1 area accounts clean=1 finding=0 check_failed=0 not_checked=0",
                "web-1 area ssh clean=2 finding=1 check_failed=0 not_checked=0",
            ]
        );
    }

    #[test]
    fn the_number_of_checks_with_no_rule_follows_the_target_line() {
        let mut item = answer()["targets"][0].clone();
        let without = lines_of(&item);
        item[WITHOUT_RULE] = json!(256);
        let mut lines = lines_of(&item);
        assert_eq!(
            lines.remove(1),
            "web-1 256 checks of the library have no rule for this release"
        );
        assert_eq!(lines, without);
    }

    #[test]
    fn the_clean_checks_with_left_out_folders_follow_the_findings() {
        let mut item = answer()["targets"][0].clone();
        let without = lines_of(&item);
        item["left_out"] = json!([{"check": "a", "folders": ["/srv/data"], "more": 2}]);
        let mut lines = lines_of(&item);
        assert_eq!(
            lines.remove(2),
            "web-1 a clean, without /srv/data and 2 more"
        );
        assert_eq!(lines, without);
    }

    #[test]
    fn the_form_of_an_answer() {
        let form = |answer: &Value| check_form(answer.as_object().unwrap());
        assert_eq!(form(&answer()), Ok(()));
        assert_eq!(form(&json!({"exit": 0, "targets": []})), Ok(()));
        for exit in [json!(2), json!("0"), Value::Null] {
            let mut bad = answer();
            bad["exit"] = exit;
            assert!(form(&bad).is_err(), "{bad}");
        }
        for (key, value) in [
            ("target", json!(1)),
            ("profile", json!(1)),
            ("corr", json!(1)),
            ("time", json!(1)),
            ("no_checks", json!("refused")),
            ("no_checks", json!({"reason": "x"})),
            ("by_area", json!([])),
            ("by_area", json!({"ssh": {"clean": 1}})),
            ("by_exposure", Value::Null),
            ("by_exposure", json!({"detection": 1})),
            ("findings", json!({})),
            ("findings", json!([{"check": "a", "rank": 1}])),
            (WITHOUT_RULE, json!("256")),
            ("left_out", json!({})),
            ("left_out", json!([{"folders": ["/a"], "more": 0}])),
            (
                "left_out",
                json!([{"check": "a", "folders": ["/a\u{1b}[2J"], "more": 0}]),
            ),
            (
                "left_out",
                json!([{"check": "a", "folders": ["/a", "/b", "/c", "/d"], "more": 0}]),
            ),
        ] {
            let mut bad = answer();
            bad["targets"][0][key] = value;
            assert!(form(&bad).is_err(), "{bad}");
        }
        // A missing `no_checks` could hide a target that was not checked.
        let mut bad = answer();
        bad["targets"][0]
            .as_object_mut()
            .unwrap()
            .remove("no_checks");
        assert!(form(&bad).is_err());
        assert!(form(&json!({"exit": 0, "targets": [1]})).is_err());
        assert!(form(&json!({"exit": 0})).is_err());
    }
}
