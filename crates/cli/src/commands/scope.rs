//! `scope check`: asks the gateway whether each target is in scope and prints the state of each.

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::gateway::{
    Limits, ask, entries, gateway_outcome, is_fingerprint, parse_response, refusal, str_of,
    string_or_null, with_reason,
};
use crate::output::Outcome;

/// `scope check`: 20 targets, the design size, at the gateway's bound of 30 seconds each, plus a
/// minute, and 1 MiB.
const SCOPE_CHECK_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(660),
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still be checking: seawall evidence verify shows the record",
};

pub(crate) fn scope_check(socket: &Path, target: Option<&str>) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("scope_check"));
    if let Some(name) = target {
        request.insert("target".into(), Value::from(name));
    }
    ask(socket, request, &SCOPE_CHECK_LIMITS, scope_outcome)
}

/// The outcome of a `scope_check` response line.
fn scope_outcome(line: &[u8]) -> Outcome {
    let response = match parse_response(line, "targets", check_scope_item) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    if let Some(outcome) = refusal(&response, "scope check") {
        return outcome;
    }
    let mut lines = Vec::new();
    let mut all_clean = true;
    for item in entries(&response, "targets") {
        let name = str_of(item.get("target"));
        let state = str_of(item.get("state"));
        all_clean &= state == "clean";
        lines.push(with_reason(format!("{name} {state}"), item));
    }
    gateway_outcome(response, lines, all_clean)
}

/// An entry of `targets` in a `scope_check` response.
fn check_scope_item(item: &Value) -> Result<(), String> {
    let Value::Object(item) = item else {
        return Err("a target is not a JSON object".into());
    };
    if !item.get("target").is_some_and(Value::is_string)
        || !item.get("state").is_some_and(Value::is_string)
    {
        return Err("a target has no string target or state".into());
    }
    if !string_or_null(item, "reason") {
        return Err("a target's reason is not a string or null".into());
    }
    if item
        .get("fingerprint")
        .is_some_and(|fp| !is_fingerprint(fp))
    {
        return Err("a target's fingerprint is not 64 lower-case hex".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn outcome(line: &str) -> Outcome {
        scope_outcome(line.as_bytes())
    }

    #[test]
    fn scope_response_with_targets() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"fingerprint":"{FP}"}},{{"target":"db-1","state":"refused","reason":"host_key_mismatch","fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, ["web-1 clean", "db-1 refused host_key_mismatch"]);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(o.error_text, None);
    }

    #[test]
    fn scope_response_all_clean_as_the_gateway_sends() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 0);
        assert_eq!(o.lines, ["web-1 clean"]);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["detail"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
        assert_eq!(json["targets"][0]["fingerprint"], FP);
    }

    #[test]
    fn scope_response_with_no_target() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
    }

    #[test]
    fn scope_refusal_with_a_fingerprint() {
        let o = outcome(&format!(
            r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(
            o.error_text.as_deref(),
            Some("scope check refused: not_in_scope")
        );
    }

    #[test]
    fn scope_record_failed_has_no_fingerprint() {
        let o = outcome(r#"{"ok":false,"error":"record_failed"}"#);
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint, None);
        assert_eq!(
            o.json_line(),
            r#"{"detail":null,"error":"record_failed","fingerprint":null,"ok":false}"#
        );
    }

    #[test]
    fn bad_scope_responses() {
        let bad_item =
            |item: &str| format!(r#"{{"ok":true,"targets":[{item}],"fingerprint":"{FP}"}}"#);
        for line in [
            "not json".to_string(),
            "[]".into(),
            format!(r#"{{"targets":[],"fingerprint":"{FP}"}}"#),
            r#"{"ok":"yes"}"#.into(),
            r#"{"ok":false,"error":"x","fingerprint":"ABC"}"#.into(),
            format!(
                r#"{{"ok":false,"error":"x","fingerprint":"{}"}}"#,
                FP.to_uppercase()
            ),
            r#"{"ok":false,"error":"x","fingerprint":null}"#.into(),
            r#"{"ok":false}"#.into(),
            r#"{"ok":true,"targets":[]}"#.into(),
            format!(r#"{{"ok":true,"fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"targets":{{}},"fingerprint":"{FP}"}}"#),
            bad_item(r#""web-1""#),
            bad_item(r#"{"state":"clean"}"#),
            bad_item(r#"{"target":"web-1"}"#),
            bad_item(r#"{"target":1,"state":"clean"}"#),
            bad_item(r#"{"target":"web-1","state":"clean","reason":3}"#),
            bad_item(r#"{"target":"web-1","state":"clean","fingerprint":"0"}"#),
        ] {
            let o = outcome(&line);
            assert_eq!(o.code, 1, "{line}");
            assert_eq!(o.json["error"], "bad_response", "{line}");
            assert_eq!(o.fingerprint, None, "{line}");
            let json: Value = serde_json::from_str(&o.json_line()).unwrap();
            assert_eq!(json["fingerprint"], Value::Null, "{line}");
        }
    }
}
