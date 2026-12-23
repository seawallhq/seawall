//! `advisories import` and `advisories status`: the security data of the distributions that the
//! gateway uses. `import` makes the gateway read the folder of `seawall-fetch` now, and both
//! print how old the data in use of each release is. The exit code is 0 only when every release
//! of the configuration has data that is not stale.

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::gateway::{
    Limits, ask_answer, check_list, entries, refusal, request, response_fingerprint, str_of,
};
use crate::output::Outcome;

/// The gateway does one import at a time, so a request can wait for another one, and it reads up
/// to 64 MiB for each release.
const IMPORT_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(600),
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still be importing. seawall advisories status shows the data \
                   in use",
};

/// The gateway answers from memory and waits for no import.
const STATUS_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: 1024 * 1024,
    timeout_hint: "The request only reads, so it can be sent again",
};

/// The reasons of an import entry. Null is new data.
const REASONS: [&str; 3] = ["unchanged", "advisory_parse_failed", "no_advisory_data"];

/// The fields of a state entry that are all null when the release has no data.
const STATE_FIELDS: [&str; 6] = [
    "source",
    "data_time",
    "age_hours",
    "stale",
    "entries",
    "sha256",
];

/// `advisories status`: one `advisories_status` request. It prints the state of each release.
pub(crate) fn status(socket: &Path) -> Outcome {
    status_within(socket, &STATUS_LIMITS)
}

fn status_within(socket: &Path, limits: &Limits) -> Outcome {
    match ask_state(socket, limits) {
        Ok(state) => Outcome {
            lines: entries(&state, "releases").map(state_line).collect(),
            error_text: None,
            fingerprint: response_fingerprint(&state),
            code: exit_code(&state),
            json: state,
        },
        Err(outcome) => outcome,
    }
}

/// `advisories import`: one `advisories_import` request, then one `advisories_status` request,
/// because the answer to an import has no age and no source. It prints the result of each
/// release, then the state of each release.
pub(crate) fn import(socket: &Path) -> Outcome {
    import_within(socket, &IMPORT_LIMITS, &STATUS_LIMITS)
}

fn import_within(socket: &Path, limits: &Limits, status_limits: &Limits) -> Outcome {
    let op = ("advisories_import", "advisories import");
    let answer = match ask_releases(socket, op, limits, check_import) {
        Ok(answer) => answer,
        Err(outcome) => return outcome,
    };
    let imports = answer.get("releases").cloned().unwrap_or_default();
    let mut lines: Vec<String> = entries(&answer, "releases").map(import_line).collect();
    let fingerprint = response_fingerprint(&answer);
    match ask_state(socket, status_limits) {
        Ok(state) => {
            lines.extend(entries(&state, "releases").map(state_line));
            let releases = state.get("releases").cloned().unwrap_or_default();
            let fields = vec![("imports", imports), ("releases", releases)];
            Outcome {
                code: exit_code(&state),
                ..Outcome::success(fields, lines, fingerprint)
            }
        }
        Err(failed) => state_unknown(&failed, imports, lines, fingerprint),
    }
}

/// The outcome of an import whose state request failed. The import is done, so its lines and its
/// `imports` stay.
fn state_unknown(
    failed: &Outcome,
    imports: Value,
    lines: Vec<String>,
    fingerprint: Option<String>,
) -> Outcome {
    let mut json = Map::new();
    json.insert("ok".into(), Value::Bool(false));
    for key in ["error", "detail"] {
        let value = failed.json.get(key).cloned().unwrap_or_default();
        json.insert(key.into(), value);
    }
    json.insert("imports".into(), imports);
    json.insert("releases".into(), Value::Null);
    let reason = failed.error_text.as_deref().unwrap_or_default();
    Outcome {
        json,
        lines,
        error_text: Some(format!(
            "the import ended, and then the state of the data is not known: {reason}"
        )),
        fingerprint: failed.fingerprint.clone().or(fingerprint),
        code: 1,
    }
}

fn ask_state(socket: &Path, limits: &Limits) -> Result<Map<String, Value>, Outcome> {
    let op = ("advisories_status", "advisories status");
    ask_releases(socket, op, limits, check_state)
}

/// Sends the operation of `op` and gives its accepted answer, whose `releases` has at least one
/// entry and whose entries pass `check_item`. The second word of `op` is the command, for the text
/// of a refusal. The error is the outcome of any other answer.
fn ask_releases(
    socket: &Path,
    (op, command): (&str, &str),
    limits: &Limits,
    check_item: fn(&Value) -> Result<(), String>,
) -> Result<Map<String, Value>, Outcome> {
    let answer = ask_answer(socket, request(op, Vec::new()), limits)?;
    if let Some(outcome) = refusal(&answer, command) {
        return Err(outcome);
    }
    check_releases(&answer, check_item)
        .map_err(|detail| Outcome::failure("bad_response", detail, None))?;
    Ok(answer)
}

/// Checks `releases`. An empty list would exit 0 with no data at all, and the configuration
/// always names a release.
fn check_releases(
    answer: &Map<String, Value>,
    check_item: fn(&Value) -> Result<(), String>,
) -> Result<(), String> {
    check_list(answer, "releases", check_item)?;
    if entries(answer, "releases").next().is_none() {
        return Err("the response names no release".into());
    }
    Ok(())
}

/// Checks one entry of the state: a string `release`, and the other fields all null or all set.
/// A missing field is not null.
fn check_state(item: &Value) -> Result<(), String> {
    let field = |key: &str| item.get(key);
    if !field("release").is_some_and(Value::is_string) {
        return Err("a release of the state has no string release".into());
    }
    if STATE_FIELDS
        .iter()
        .all(|key| field(key).is_some_and(Value::is_null))
    {
        return Ok(());
    }
    for key in STATE_FIELDS {
        let valid = field(key).is_some_and(|value| match key {
            "source" => matches!(value.as_str(), Some("feed" | "kept_copy")),
            "stale" => value.is_boolean(),
            "age_hours" | "entries" => value.is_u64(),
            _ => value.is_string(),
        });
        if !valid {
            return Err(format!("a release of the state has no valid {key}"));
        }
    }
    Ok(())
}

/// Checks one entry of the import: a string `release`, a bool `imported`, a `reason` that is null
/// or a known word, and the other fields set or null. A missing field is not null.
fn check_import(item: &Value) -> Result<(), String> {
    for key in [
        "release",
        "imported",
        "reason",
        "older_than",
        "data_time",
        "sha256",
        "entries",
    ] {
        let valid = item.get(key).is_some_and(|value| match key {
            "release" => value.is_string(),
            "imported" => value.is_boolean(),
            "reason" => value.is_null() || value.as_str().is_some_and(|r| REASONS.contains(&r)),
            "entries" => value.is_null() || value.is_u64(),
            _ => value.is_null() || value.is_string(),
        });
        if !valid {
            return Err(format!("a release of the import has no valid {key}"));
        }
    }
    Ok(())
}

/// 0 when every release of the state has data that is not stale.
fn exit_code(state: &Map<String, Value>) -> u8 {
    let fresh = |item: &Value| item.get("stale") == Some(&Value::Bool(false));
    u8::from(!entries(state, "releases").all(fresh))
}

/// `<release> <state> source=<source> data_time=<time> age_hours=<n>`, with `-` for each value
/// of a release without data.
fn state_line(item: &Value) -> String {
    let state = match item["stale"].as_bool() {
        Some(false) => "fresh",
        Some(true) => "stale",
        None => "missing",
    };
    let or_dash = |key: &str| item[key].as_str().unwrap_or("-");
    let age = item["age_hours"]
        .as_u64()
        .map_or("-".into(), |hours| hours.to_string());
    format!(
        "{} {state} source={} data_time={} age_hours={age}",
        str_of(item.get("release")),
        or_dash("source"),
        or_dash("data_time"),
    )
}

/// `<release> import <result>`, with ` older_than=<time>` when the data in use is now older.
fn import_line(item: &Value) -> String {
    let result = item["reason"].as_str().unwrap_or("imported");
    let line = format!("{} import {result}", str_of(item.get("release")));
    match item["older_than"].as_str() {
        Some(time) => format!("{line} older_than={time}"),
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::thread;

    use serde_json::json;

    const TIME: &str = "2026-12-20T00:00:00Z";
    const FP: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn state(source: &str, age_hours: u64, stale: bool) -> Value {
        json!({
            "release": "debian-13", "source": source, "data_time": TIME,
            "age_hours": age_hours, "stale": stale, "entries": 2, "sha256": FP,
        })
    }

    fn no_data() -> Value {
        json!({
            "release": "debian-13", "source": null, "data_time": null, "age_hours": null,
            "stale": null, "entries": null, "sha256": null,
        })
    }

    fn imported(reason: Value, older_than: Value) -> Value {
        json!({
            "release": "debian-13", "imported": reason.is_null(), "reason": reason,
            "older_than": older_than, "data_time": TIME, "sha256": FP, "entries": 2,
        })
    }

    #[test]
    fn the_line_of_each_state() {
        for (item, line) in [
            (
                state("feed", 5, false),
                "debian-13 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5",
            ),
            (
                state("kept_copy", 200, true),
                "debian-13 stale source=kept_copy data_time=2026-12-20T00:00:00Z age_hours=200",
            ),
            (
                no_data(),
                "debian-13 missing source=- data_time=- age_hours=-",
            ),
        ] {
            assert_eq!(check_state(&item), Ok(()));
            assert_eq!(state_line(&item), line);
        }
    }

    #[test]
    fn the_line_of_each_import_result() {
        for (reason, older_than, line) in [
            (Value::Null, Value::Null, "debian-13 import imported"),
            (
                Value::Null,
                json!(TIME),
                "debian-13 import imported older_than=2026-12-20T00:00:00Z",
            ),
            (
                json!("unchanged"),
                Value::Null,
                "debian-13 import unchanged",
            ),
            (
                json!("unchanged"),
                json!(TIME),
                "debian-13 import unchanged older_than=2026-12-20T00:00:00Z",
            ),
            (
                json!("advisory_parse_failed"),
                Value::Null,
                "debian-13 import advisory_parse_failed",
            ),
            (
                json!("no_advisory_data"),
                Value::Null,
                "debian-13 import no_advisory_data",
            ),
        ] {
            let item = imported(reason, older_than);
            assert_eq!(check_import(&item), Ok(()));
            assert_eq!(import_line(&item), line);
        }
    }

    /// Each value of `broken` in its field, and each field left out, fails `check`.
    fn assert_broken(
        good: &Value,
        broken: &[(&str, Value)],
        check: fn(&Value) -> Result<(), String>,
    ) {
        assert_eq!(check(good), Ok(()));
        for (key, value) in broken {
            let mut bad = good.clone();
            bad[*key] = value.clone();
            assert!(check(&bad).is_err(), "{bad}");
        }
        for key in good.as_object().unwrap().keys() {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(check(&bad).is_err(), "{bad}");
        }
        assert!(check(&json!("debian-13")).is_err());
    }

    #[test]
    fn the_form_of_a_state_entry() {
        let broken = [
            ("release", json!(1)),
            ("source", json!("download")),
            ("source", Value::Null),
            // Data without a date never counts as fresh.
            ("data_time", Value::Null),
            ("data_time", json!(1)),
            ("age_hours", json!(-1)),
            ("age_hours", json!(1.5)),
            ("age_hours", Value::Null),
            ("stale", json!("false")),
            ("stale", Value::Null),
            ("entries", json!("2")),
            ("sha256", Value::Null),
        ];
        assert_broken(&state("feed", 5, false), &broken, check_state);
        let broken = [("release", Value::Null), ("stale", json!(false))];
        assert_broken(&no_data(), &broken, check_state);
    }

    #[test]
    fn the_form_of_an_import_entry() {
        let broken = [
            ("release", Value::Null),
            ("imported", json!("true")),
            ("reason", json!("skipped")),
            ("reason", json!(1)),
            ("older_than", json!(1)),
            ("data_time", json!(1)),
            ("sha256", json!(1)),
            ("entries", json!(-1)),
        ];
        assert_broken(&imported(Value::Null, Value::Null), &broken, check_import);
        let mut nothing = imported(json!("no_advisory_data"), Value::Null);
        for key in ["data_time", "sha256", "entries"] {
            nothing[key] = Value::Null;
        }
        assert_eq!(check_import(&nothing), Ok(()));
    }

    #[test]
    fn an_answer_without_a_release_is_malformed() {
        for answer in [json!({}), json!({"releases": {}}), json!({"releases": []})] {
            let answer = answer.as_object().unwrap();
            assert!(check_releases(answer, check_state).is_err(), "{answer:?}");
        }
    }

    #[test]
    fn the_exit_code_needs_fresh_data_of_every_release() {
        let code = |releases: Value| exit_code(json!({"releases": releases}).as_object().unwrap());
        let fresh = || state("feed", 5, false);
        assert_eq!(code(json!([fresh(), fresh()])), 0);
        assert_eq!(code(json!([fresh(), state("feed", 200, true)])), 1);
        assert_eq!(code(json!([no_data(), fresh()])), 1);
    }

    #[test]
    fn the_hint_of_an_import_says_where_to_look() {
        let hint = IMPORT_LIMITS.timeout_hint;
        for part in ["can still be importing", "seawall advisories status"] {
            assert!(hint.contains(part), "{hint}");
        }
    }

    /// A socket that takes connections and answers none of them, except through [`answer_one`].
    struct Silent {
        listener: UnixListener,
        path: PathBuf,
    }

    impl Silent {
        fn new(name: &str) -> Silent {
            let path = std::env::temp_dir().join(format!("adv-{}-{name}", std::process::id()));
            let _ = fs::remove_file(&path);
            let listener = UnixListener::bind(&path).unwrap();
            Silent { listener, path }
        }

        /// The request lines of the connections that wait. A command that has ended has closed
        /// each of them, so each read ends.
        fn waiting(&self) -> Vec<String> {
            self.listener.set_nonblocking(true).unwrap();
            let mut requests = Vec::new();
            loop {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let mut line = String::new();
                        BufReader::new(stream).read_line(&mut line).unwrap();
                        requests.push(line);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return requests,
                    Err(e) => panic!("{e}"),
                }
            }
        }
    }

    impl Drop for Silent {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn short(limits: &Limits) -> Limits {
        Limits {
            read_timeout: Duration::from_millis(100),
            ..*limits
        }
    }

    const IMPORT_REQUEST: &str = "{\"op\":\"advisories_import\"}\n";
    const STATUS_REQUEST: &str = "{\"op\":\"advisories_status\"}\n";

    #[test]
    fn a_status_that_gets_no_answer_ends() {
        let socket = Silent::new("status");
        let outcome = status_within(&socket.path, &short(&STATUS_LIMITS));
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.json["error"], "gateway_unreachable");
        assert_eq!(socket.waiting(), [STATUS_REQUEST]);
    }

    #[test]
    fn an_import_that_gets_no_answer_asks_for_no_state() {
        let socket = Silent::new("import");
        let limits = short(&IMPORT_LIMITS);
        let outcome = import_within(&socket.path, &limits, &STATUS_LIMITS);
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.json["error"], "gateway_unreachable");
        assert!(outcome.lines.is_empty());
        let text = outcome.error_text.unwrap();
        assert!(text.contains(IMPORT_LIMITS.timeout_hint), "{text}");
        assert_eq!(socket.waiting(), [IMPORT_REQUEST]);
    }

    #[test]
    fn an_import_whose_state_gets_no_answer_keeps_its_result() {
        let socket = Silent::new("second");
        let imports = json!([imported(Value::Null, Value::Null)]);
        let answer = json!({"ok": true, "releases": imports, "fingerprint": FP});
        let outcome = thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = socket.listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert_eq!(line, IMPORT_REQUEST);
                stream.write_all(format!("{answer}\n").as_bytes()).unwrap();
            });
            // The first answer comes from a thread, so only the second limit is short.
            import_within(&socket.path, &IMPORT_LIMITS, &short(&STATUS_LIMITS))
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.lines, ["debian-13 import imported"]);
        assert_eq!(outcome.json["ok"], false);
        assert_eq!(outcome.json["error"], "gateway_unreachable");
        assert_eq!(outcome.json["imports"], imports);
        assert_eq!(outcome.json["releases"], Value::Null);
        assert_eq!(outcome.fingerprint.as_deref(), Some(FP));
        let text = outcome.error_text.unwrap();
        let start = "the import ended, and then the state of the data is not known: \
                     gateway_unreachable: no answer in time";
        assert!(text.starts_with(start), "{text}");
        assert_eq!(socket.waiting(), [STATUS_REQUEST]);
    }
}
