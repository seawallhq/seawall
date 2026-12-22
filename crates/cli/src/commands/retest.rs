//! `retest`: asks the gateway to run again the checks behind closed findings and open human-only
//! findings, and every check with `retest = "always"` on every target. It prints the lines of
//! `check` and what the gateway skipped.

use std::path::Path;

use serde_json::{Map, Value};

use crate::commands::check::{CHECK_LIMITS, check_check_item, check_line};
use crate::gateway::{ask, check_list, entries, gateway_outcome, parse_response, refusal, str_of};
use crate::output::Outcome;

pub(crate) fn retest(socket: &Path) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("retest"));
    ask(socket, request, &CHECK_LIMITS, retest_outcome)
}

/// The outcome of a `retest` response line: the lines of `check`, then `skipped: <name>` for
/// each target that the scope file does not hold, and `skipped check: <target> <check id>` for
/// each pair whose check id names no built-in check.
fn retest_outcome(line: &[u8]) -> Outcome {
    let response = match parse_response(line, "lines", check_check_item) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    if let Some(outcome) = refusal(&response, "retest") {
        return outcome;
    }
    if let Err(detail) = check_list(&response, "skipped", check_skipped_item)
        .and_then(|()| check_list(&response, "skipped_checks", check_skipped_check))
    {
        return Outcome::failure("bad_response", detail, None);
    }
    let mut lines = Vec::new();
    let mut all_clean = true;
    for item in entries(&response, "lines") {
        all_clean &= str_of(item.get("state")) == "clean";
        lines.push(check_line(item));
    }
    for name in entries(&response, "skipped") {
        lines.push(format!("skipped: {}", str_of(Some(name))));
    }
    for item in entries(&response, "skipped_checks") {
        lines.push(format!(
            "skipped check: {} {}",
            str_of(item.get("target")),
            str_of(item.get("check"))
        ));
    }
    gateway_outcome(response, lines, all_clean)
}

/// An entry of `skipped` in a `retest` response: a target name.
fn check_skipped_item(item: &Value) -> Result<(), String> {
    if item.is_string() {
        Ok(())
    } else {
        Err("a skipped target is not a string".into())
    }
}

/// An entry of `skipped_checks` in a `retest` response.
fn check_skipped_check(item: &Value) -> Result<(), String> {
    if item.get("target").is_some_and(Value::is_string)
        && item.get("check").is_some_and(Value::is_string)
    {
        Ok(())
    } else {
        Err("a skipped check has no string target or check".into())
    }
}
