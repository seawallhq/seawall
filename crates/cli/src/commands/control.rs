//! `stop` and `resume`: each sends one request to the gateway socket through the exchange of
//! `scope check` and `check`, and follows their output rules. The design is
//! docs/designs/seawall.md: "Processes on the tool's machine" (Stop).
//!
//! Exit codes: 0 when the gateway accepted `stop` or `resume`. 1 otherwise.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use super::fix::{MAX_RESPONSE, REQUEST_HINT};
use crate::gateway::{Limits, ask, parse_gateway, refusal, request, response_fingerprint};
use crate::output::Outcome;

/// `stop` and `resume`: one record write, in a minute.
const CONTROL_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: MAX_RESPONSE,
    timeout_hint: REQUEST_HINT,
};

pub(crate) fn stop(socket: &Path) -> Outcome {
    ask(socket, request("stop", vec![]), &CONTROL_LIMITS, |line| {
        control_outcome(line, "stop")
    })
}

pub(crate) fn resume(socket: &Path) -> Outcome {
    ask(socket, request("resume", vec![]), &CONTROL_LIMITS, |line| {
        control_outcome(line, "resume")
    })
}

/// The outcome of a `stop` or `resume` response line: `gateway: stopped` or `gateway: running`.
fn control_outcome(line: &[u8], command: &str) -> Outcome {
    let response = match parse_gateway(line) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    if let Some(outcome) = refusal(&response, command) {
        return outcome;
    }
    let Some(stopped) = response.get("stopped").and_then(Value::as_bool) else {
        return Outcome::failure(
            "bad_response",
            "the response has no bool stopped".into(),
            None,
        );
    };
    let state = if stopped { "stopped" } else { "running" };
    Outcome {
        json: response.clone(),
        lines: vec![format!("gateway: {state}")],
        error_text: None,
        fingerprint: response_fingerprint(&response),
        code: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn bad_response(o: &Outcome) -> String {
        assert_eq!(o.code, 1);
        assert_eq!(o.json["error"], "bad_response", "{:?}", o.json);
        o.json["detail"].as_str().unwrap().to_string()
    }

    #[test]
    fn stop_and_resume() {
        let o = control_outcome(
            format!(r#"{{"ok":true,"stopped":true,"fingerprint":"{FP}"}}"#).as_bytes(),
            "stop",
        );
        assert_eq!(o.code, 0);
        assert_eq!(o.lines, ["gateway: stopped"]);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));

        let o = control_outcome(
            format!(r#"{{"ok":true,"stopped":false,"fingerprint":"{FP}"}}"#).as_bytes(),
            "resume",
        );
        assert_eq!(o.code, 0);
        assert_eq!(o.lines, ["gateway: running"]);

        let o = control_outcome(
            format!(r#"{{"ok":false,"error":"not_allowed","fingerprint":"{FP}"}}"#).as_bytes(),
            "resume",
        );
        assert_eq!(o.code, 1);
        assert_eq!(o.error_text.as_deref(), Some("resume refused: not_allowed"));

        for bad in [
            format!(r#"{{"ok":true,"stopped":"yes","fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"fingerprint":"{FP}"}}"#),
            r#"{"ok":true,"stopped":true}"#.to_string(),
        ] {
            bad_response(&control_outcome(bad.as_bytes(), "stop"));
        }
    }
}
