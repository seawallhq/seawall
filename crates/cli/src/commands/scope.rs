//! `scope check`: asks the gateway whether each target is in scope and prints the state of each,
//! with a line for each approver key that a target lacks or still enrolls after its revocation.

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::gateway::{
    Limits, ask, entries, gateway_outcome, is_fingerprint, parse_response, refusal, str_of,
    string_or_null, with_reason,
};
use crate::output::Outcome;

/// `scope check`: 20 targets, the design size, at two calls of the gateway's bound of 30 seconds
/// each (the gate and the read of `approver_keys`), plus a minute, and 1 MiB.
const SCOPE_CHECK_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(1260),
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
        let findings = key_lines(name, item.get("approver_keys"));
        all_clean &= findings.is_empty();
        lines.extend(findings);
    }
    gateway_outcome(response, lines, all_clean)
}

/// The lines of a target's `approver_keys` object: `<name> key_missing <key id>`,
/// `<name> key_revoked <fingerprint>`, `<name> target_approvers_invalid <reason>` and
/// `<name> approver_keys_unread <error> [<detail>]`. A missing or null object gives none.
fn key_lines(name: &str, keys: Option<&Value>) -> Vec<String> {
    let Some(Value::Object(keys)) = keys else {
        return Vec::new();
    };
    let list = |field: &str| -> Vec<&str> {
        keys.get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    };
    let mut lines = Vec::new();
    for id in list("missing") {
        lines.push(format!("{name} key_missing {id}"));
    }
    for fingerprint in list("revoked") {
        lines.push(format!("{name} key_revoked {fingerprint}"));
    }
    if let Some(reason) = keys.get("invalid").and_then(Value::as_str) {
        lines.push(format!("{name} target_approvers_invalid {reason}"));
    }
    if let Some(error) = keys.get("error").and_then(Value::as_str) {
        let line = match keys.get("detail").and_then(Value::as_str) {
            Some(detail) if error == "approvers_file_invalid" => {
                format!("{name} approver_keys_unread {error} {detail}")
            }
            _ => format!("{name} approver_keys_unread {error}"),
        };
        lines.push(line);
    }
    lines
}

/// The form of a target's `approver_keys`: missing, null, or an object whose `missing` and
/// `revoked` are arrays of strings and whose `invalid`, `error` and `detail` are strings, null
/// or missing.
fn check_approver_keys(keys: Option<&Value>) -> Result<(), String> {
    let keys = match keys {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Object(keys)) => keys,
        Some(_) => return Err("a target's approver_keys is not an object or null".into()),
    };
    for list in ["missing", "revoked"] {
        let strings = keys
            .get(list)
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().all(Value::is_string));
        if !strings {
            return Err(format!(
                "a target's approver_keys.{list} is not an array of strings"
            ));
        }
    }
    for field in ["invalid", "error", "detail"] {
        if !string_or_null(keys, field) {
            return Err(format!(
                "a target's approver_keys.{field} is not a string or null"
            ));
        }
    }
    Ok(())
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
    check_approver_keys(item.get("approver_keys"))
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

    /// A response with one `clean` target `web-1` whose `approver_keys` is `keys`.
    fn keys_response(keys: &str) -> String {
        format!(
            r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"approver_keys":{keys},"fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
        )
    }

    fn keys(missing: &str, revoked: &str, invalid: &str, error: &str, detail: &str) -> String {
        format!(
            r#"{{"missing":{missing},"revoked":{revoked},"invalid":{invalid},"error":{error},"detail":{detail}}}"#
        )
    }

    #[test]
    fn scope_response_with_no_key_finding_is_clean() {
        for k in [keys("[]", "[]", "null", "null", "null"), "null".into()] {
            let o = outcome(&keys_response(&k));
            assert_eq!(o.code, 0, "{k}");
            assert_eq!(o.lines, ["web-1 clean"], "{k}");
        }
    }

    #[test]
    fn scope_response_with_key_findings() {
        let fp = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        let o = outcome(&keys_response(&keys(
            r#"["alice","bob"]"#,
            &format!(r#"["{fp}"]"#),
            "null",
            "null",
            "null",
        )));
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                "web-1 clean".to_string(),
                "web-1 key_missing alice".into(),
                "web-1 key_missing bob".into(),
                format!("web-1 key_revoked {fp}"),
            ]
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));

        let o = outcome(&keys_response(&keys(
            "[]",
            "[]",
            r#""bad_owner""#,
            "null",
            "null",
        )));
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            ["web-1 clean", "web-1 target_approvers_invalid bad_owner"]
        );

        let o = outcome(&keys_response(&keys(
            "[]",
            "[]",
            "null",
            r#""helper_refused""#,
            "null",
        )));
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            ["web-1 clean", "web-1 approver_keys_unread helper_refused"]
        );

        let o = outcome(&keys_response(&keys(
            "[]",
            "[]",
            "null",
            r#""approvers_file_invalid""#,
            r#""/etc/seawall/approvers: line 2 is empty""#,
        )));
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                "web-1 clean",
                "web-1 approver_keys_unread approvers_file_invalid /etc/seawall/approvers: line 2 is empty"
            ]
        );
    }

    #[test]
    fn scope_response_without_approver_keys_prints_no_key_line() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"fingerprint":"{FP}"}},{{"target":"db-1","state":"check_failed","reason":"unreachable","approver_keys":null,"fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, ["web-1 clean", "db-1 check_failed unreachable"]);
    }

    #[test]
    fn bad_approver_keys() {
        for k in [
            r#""none""#.to_string(),
            "[]".into(),
            "3".into(),
            keys(r#""alice""#, "[]", "null", "null", "null"),
            keys("[]", "{}", "null", "null", "null"),
            keys("[1]", "[]", "null", "null", "null"),
            keys("[]", r#"[null]"#, "null", "null", "null"),
            keys("[]", "[]", "5", "null", "null"),
            keys("[]", "[]", "null", "true", "null"),
            keys("[]", "[]", "null", r#""x""#, "[]"),
            r#"{"revoked":[],"invalid":null,"error":null,"detail":null}"#.into(),
        ] {
            let o = outcome(&keys_response(&k));
            assert_eq!(o.code, 1, "{k}");
            assert_eq!(o.json["error"], "bad_response", "{k}");
            assert!(o.lines.is_empty(), "{k}");
        }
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
