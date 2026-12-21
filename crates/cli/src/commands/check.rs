//! `check`: asks the gateway to run its checks and prints one line for each result.

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::gateway::{
    Limits, ask, entries, gateway_outcome, parse_response, refusal, str_of, string_or_null,
    with_reason,
};
use crate::output::Outcome;

/// `check`: 20 targets at the gateway's bound of 360 seconds each, plus a minute. The size is 20
/// targets × 12 reads × 64 KiB of `detail`, 15 MiB, plus room for the JSON.
pub(crate) const CHECK_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(7260),
    max_response: 16 * 1024 * 1024,
    timeout_hint: "The gateway can still be checking: seawall status shows the states that the \
                   gateway has written so far",
};

pub(crate) fn check(socket: &Path, target: Option<&str>) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("check"));
    if let Some(name) = target {
        request.insert("target".into(), Value::from(name));
    }
    ask(socket, request, &CHECK_LIMITS, check_outcome)
}

/// The outcome of a `check` response line.
fn check_outcome(line: &[u8]) -> Outcome {
    let response = match parse_response(line, "lines", check_check_item) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    if let Some(outcome) = refusal(&response, "check") {
        return outcome;
    }
    let mut lines = Vec::new();
    let mut all_clean = true;
    for item in entries(&response, "lines") {
        all_clean &= str_of(item.get("state")) == "clean";
        lines.push(check_line(item));
    }
    gateway_outcome(response, lines, all_clean)
}

/// The text line of an entry of `lines` in a `check` or `fix_plan` response:
/// `<target> <check> <state> [<reason>]`.
pub(crate) fn check_line(item: &Value) -> String {
    let name = str_of(item.get("target"));
    // A gate entry has no check id. `-` keeps four columns and is never a check id.
    let check = item.get("check").and_then(Value::as_str).unwrap_or("-");
    let state = str_of(item.get("state"));
    with_reason(format!("{name} {check} {state}"), item)
}

/// An entry of `lines` in a `check` response. `results` is passed through and not checked.
pub(crate) fn check_check_item(item: &Value) -> Result<(), String> {
    let Value::Object(item) = item else {
        return Err("a line is not a JSON object".into());
    };
    if !item.get("target").is_some_and(Value::is_string)
        || !item.get("state").is_some_and(Value::is_string)
    {
        return Err("a line has no string target or state".into());
    }
    if !item
        .get("check")
        .is_some_and(|c| c.is_string() || c.is_null())
    {
        return Err("a line's check is not a string or null".into());
    }
    if !string_or_null(item, "reason") {
        return Err("a line's reason is not a string or null".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn check_line(item: &str) -> Outcome {
        check_outcome(format!(r#"{{"ok":true,"lines":[{item}],"fingerprint":"{FP}"}}"#).as_bytes())
    }

    #[test]
    fn check_response_with_a_finding_and_a_gate_entry() {
        let o = check_outcome(
            format!(
                r#"{{"ok":true,"lines":[{{"target":"web-1","check":"ssh-password-login","state":"finding","reason":null,"results":[],"fingerprint":"{FP}"}},{{"target":"web-1","check":"open-port","state":"check_failed","reason":"read_failed","results":[{{"argument":null}}],"fingerprint":"{FP}"}},{{"target":"db-1","check":null,"state":"refused","reason":"host_key_mismatch","results":[],"fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
            )
            .as_bytes(),
        );
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                "web-1 ssh-password-login finding",
                "web-1 open-port check_failed read_failed",
                "db-1 - refused host_key_mismatch",
            ]
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(o.error_text, None);
        assert_eq!(o.json["lines"][1]["results"][0]["argument"], Value::Null);
    }

    #[test]
    fn the_target_line_is_not_clean() {
        let o = check_line(&format!(
            r#"{{"target":"web-1","check":null,"state":"not_checked","reason":"no_checks_for_distribution","items":[],"results":[],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, ["web-1 - not_checked no_checks_for_distribution"]);
    }

    #[test]
    fn check_response_all_clean() {
        let o = check_line(&format!(
            r#"{{"target":"web-1","check":"open-port","state":"clean","reason":null,"results":[],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 0);
        assert_eq!(o.lines, ["web-1 open-port clean"]);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["detail"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
    }

    #[test]
    fn check_response_with_no_line() {
        let o =
            check_outcome(format!(r#"{{"ok":true,"lines":[],"fingerprint":"{FP}"}}"#).as_bytes());
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
    }

    #[test]
    fn check_refusals() {
        let o = check_outcome(
            format!(r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#).as_bytes(),
        );
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(o.error_text.as_deref(), Some("check refused: not_in_scope"));

        let o = check_outcome(br#"{"ok":false,"error":"record_failed"}"#);
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint, None);
        assert_eq!(
            o.json_line(),
            r#"{"detail":null,"error":"record_failed","fingerprint":null,"ok":false}"#
        );
    }

    #[test]
    fn bad_check_responses() {
        for line in [
            r#"{"ok":true,"lines":[]}"#.to_string(),
            format!(r#"{{"ok":true,"targets":[],"fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"lines":{{}},"fingerprint":"{FP}"}}"#),
            r#"{"ok":false}"#.into(),
        ]
        .into_iter()
        .chain(
            [
                r#""web-1""#,
                r#"{"check":"a","state":"clean"}"#,
                r#"{"target":"web-1","check":"a"}"#,
                r#"{"target":"web-1","state":"clean"}"#,
                r#"{"target":"web-1","check":1,"state":"clean"}"#,
                r#"{"target":2,"check":"a","state":"clean"}"#,
                r#"{"target":"web-1","check":"a","state":"clean","reason":3}"#,
            ]
            .map(|item| format!(r#"{{"ok":true,"lines":[{item}],"fingerprint":"{FP}"}}"#)),
        ) {
            let o = check_outcome(line.as_bytes());
            assert_eq!(o.code, 1, "{line}");
            assert_eq!(o.json["error"], "bad_response", "{line}");
            assert_eq!(o.fingerprint, None, "{line}");
        }
    }
}
