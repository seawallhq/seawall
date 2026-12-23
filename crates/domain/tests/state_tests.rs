//! The proof state of domains, folded from lines of the record.

use std::fs;
use std::path::Path;

use domain::proof::LAPSE;
use domain::state::{DomainState, Domains, ProofResult};
use serde_json::{Value, json};

const TOKEN: &str = "abababababababababababababababababababababababababababababababab";
const DAY: &str = "2026-12-19";

/// The lines of a record of crates/evidence/tests/sample/.
fn sample(name: &str) -> Vec<Value> {
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../evidence/tests/sample");
    let folder = samples.join(name).join("record");
    let mut files: Vec<_> = fs::read_dir(folder)
        .expect("the sample")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|end| end == "jsonl"))
        .collect();
    files.sort();
    let text: String = files
        .iter()
        .map(|path| fs::read_to_string(path).expect("text"))
        .collect();
    let lines = text.lines();
    lines
        .map(|line| serde_json::from_str(line).expect("json"))
        .collect()
}

fn fold(lines: &[Value]) -> Domains {
    let mut domains = Domains::default();
    for line in lines {
        domains.add(line).expect("a good line");
    }
    domains
}

/// A `proof` line. `time` is `HH:MM:SS` of one day.
fn line(domain: &str, time: &str, action: &str, state: Option<&str>) -> Value {
    let outputs = match action {
        "domain_add" => json!({"label": "x", "token": TOKEN, "value": "x"}),
        _ => json!({"lapsed": false, "servers": []}),
    };
    json!({
        "v": 3, "seq": 7, "time": format!("{DAY}T{time}Z"), "kind": "proof",
        "target": domain, "action": action, "inputs": {"method": "dns"},
        "outputs": outputs, "state": state,
    })
}

fn add(time: &str) -> Value {
    line("z.test", time, "domain_add", None)
}

fn result(time: &str, state: &str) -> Value {
    line("z.test", time, "domain_prove", Some(state))
}

/// Whether `z.test` is lapsed after each of these results.
fn lapses(results: &[(&str, &str)]) -> Vec<bool> {
    let mut domains = fold(&[add("00:00:00")]);
    let mut after = |(time, state): &(&str, &str)| {
        domains.add(&result(time, state)).expect("a good line");
        let state = domains.get("z.test").expect("a state");
        state.lapsed
    };
    results.iter().map(&mut after).collect()
}

#[test]
fn the_lines_of_the_sample_give_the_state() {
    let lines = sample("v3");
    let is_proof = |line: &&Value| line["kind"] == "proof";
    assert_eq!(lines.iter().filter(is_proof).count(), 3);

    let mut domains = Domains::default();
    let mut states: Vec<DomainState> = Vec::new();
    for line in &lines {
        domains.add(line).expect("a good line");
        if is_proof(&line) {
            states.push(domains.get("range.test").expect("a state").clone());
        }
    }
    // 2026-12-19T09:00:00Z.
    let start = 1_797_670_800;
    let result = |time, proved| Some(ProofResult { time, proved });
    let latest: Vec<_> = states.iter().map(|state| state.latest).collect();
    assert_eq!(
        latest,
        [None, result(start + 60, true), result(start + 120, false)]
    );
    assert!(
        states
            .iter()
            .all(|state| state.token == TOKEN && !state.lapsed)
    );
    assert!(domains.get("other.test").is_none());

    // A second fold of the same lines gives the same state.
    assert_eq!(fold(&lines), domains);
}

#[test]
fn lines_of_earlier_versions_are_skipped() {
    let mut versions = Vec::new();
    for name in ["v1", "mixed"] {
        let lines = sample(name);
        versions.extend(lines.iter().map(|line| line["v"].clone()));
        let old: Vec<Value> = lines.into_iter().filter(|line| line["v"] != 3).collect();
        assert_eq!(fold(&old), Domains::default());
    }
    assert!(versions.contains(&json!(1)) && versions.contains(&json!(2)));
}

#[test]
fn every_result_action_folds_alike() {
    for action in ["domain_prove", "daily", "before_run"] {
        let results = [("01:00:00", "not_proved"), ("02:00:00", "not_proved")];
        let mut domains = fold(&[add("00:00:00")]);
        for (time, state) in results {
            let line = line("z.test", time, action, Some(state));
            domains.add(&line).expect("a good line");
        }
        let state = domains.get("z.test").expect("a state");
        assert!(state.lapsed && state.latest.is_some_and(|result| !result.proved));
        let line = line("z.test", "03:00:00", action, Some("proved"));
        domains.add(&line).expect("a good line");
        let state = domains.get("z.test").expect("a state");
        assert!(!state.lapsed && state.latest.is_some_and(|result| result.proved));
    }
}

#[test]
fn a_domain_lapses_after_an_hour_of_failures() {
    assert_eq!(LAPSE.as_secs(), 3600);
    const NO: &str = "not_proved";
    const YES: &str = "proved";
    for (results, expected) in [
        (vec![("01:00:00", NO), ("01:59:59", NO)], vec![false, false]),
        (vec![("01:00:00", NO), ("02:00:00", NO)], vec![false, true]),
        // A third failure soon after the second does not end the lapse.
        (
            vec![("01:00:00", NO), ("02:00:00", NO), ("02:10:00", NO)],
            vec![false, true, true],
        ),
        (
            vec![("01:00:00", NO), ("02:00:00", NO), ("02:10:00", YES)],
            vec![false, true, false],
        ),
        // A good result between two failures starts the hour again.
        (
            vec![
                ("01:00:00", NO),
                ("01:30:00", YES),
                ("02:00:00", NO),
                ("02:59:59", NO),
                ("03:00:00", NO),
            ],
            vec![false, false, false, false, true],
        ),
        // A time that goes back starts no lapse and ends none. The hour then counts from it, so a
        // clock that was ahead does not delay the lapse.
        (
            vec![("03:00:00", NO), ("01:00:00", NO), ("03:59:59", NO)],
            vec![false, false, true],
        ),
        (
            vec![
                ("23:00:00", NO),
                ("01:00:00", NO),
                ("01:59:59", NO),
                ("02:00:00", NO),
            ],
            vec![false, false, false, true],
        ),
        (
            vec![("01:00:00", NO), ("02:00:00", NO), ("00:30:00", NO)],
            vec![false, true, true],
        ),
    ] {
        assert_eq!(lapses(&results), expected, "{results:?}");
    }

    // Failures 10 minutes apart: the seventh comes one hour after the first.
    let times: Vec<String> = (0..7)
        .map(|n| format!("{:02}:{:02}:00", 1 + n / 6, n % 6 * 10))
        .collect();
    let results: Vec<_> = times.iter().map(|time| (time.as_str(), NO)).collect();
    let expected = [false, false, false, false, false, false, true];
    assert_eq!(lapses(&results), expected);
}

#[test]
fn a_new_token_clears_the_result_and_the_lapse() {
    let mut domains = fold(&[
        add("00:00:00"),
        result("01:00:00", "not_proved"),
        result("02:00:00", "not_proved"),
    ]);
    assert!(domains.get("z.test").expect("a state").lapsed);
    let mut again = add("02:30:00");
    let token = "0".repeat(64);
    again["outputs"]["token"] = json!(token);
    domains.add(&again).expect("a good line");
    let state = domains.get("z.test").expect("a state");
    assert_eq!((state.token.as_str(), state.latest), (token.as_str(), None));
    assert!(!state.lapsed);
    // The failures of the old token do not count for the new one.
    domains
        .add(&result("03:00:00", "not_proved"))
        .expect("a good line");
    assert!(!domains.get("z.test").expect("a state").lapsed);
}

#[test]
fn domains_do_not_mix() {
    let names: Vec<String> = (0..50).map(|n| format!("d{n}.test")).collect();
    let mut domains = Domains::default();
    let steps = [
        ("00:00:00", "domain_add"),
        ("01:00:00", "daily"),
        ("02:00:00", "daily"),
    ];
    for (time, action) in steps {
        for (n, name) in names.iter().enumerate() {
            let state = if n % 2 == 0 { "proved" } else { "not_proved" };
            let state = (action != "domain_add").then_some(state);
            let line = line(name, time, action, state);
            domains.add(&line).expect("a good line");
        }
    }
    for (n, name) in names.iter().enumerate() {
        let state = domains.get(name).expect("a state");
        assert_eq!(state.lapsed, n % 2 == 1, "{name}");
    }
}

#[test]
fn unknown_lines_are_refused_with_their_number() {
    let good_add = add("00:00:00");
    let good_result = result("01:00:00", "proved");
    let changes: [(&Value, &str, Value); 21] = [
        (&good_add, "/action", json!("domain_drop")),
        (&good_add, "/action", json!(null)),
        (&good_add, "/state", json!("proved")),
        (&good_add, "/inputs", json!({"method": "file"})),
        (&good_add, "/inputs", json!({})),
        (&good_add, "/outputs/token", json!("AB")),
        (&good_add, "/outputs/token", json!(TOKEN.to_uppercase())),
        (&good_add, "/outputs/token", json!(null)),
        (&good_add, "/target", json!("Z.test")),
        (&good_add, "/target", json!(null)),
        (&good_add, "/time", json!("2026-12-19")),
        (&good_result, "/state", json!(null)),
        (&good_result, "/state", json!("ok")),
        (&good_result, "/target", json!("other.test")),
        (&good_result, "/inputs/method", json!("file")),
        (&good_result, "/time", json!(1)),
        (&good_result, "/action", json!("domain_add")),
        (&good_result, "/kind", json!(null)),
        (&line("z.test", "01:00:00", "daily", None), "/seq", json!(7)),
        (
            &line("z.test", "01:00:00", "before_run", None),
            "/seq",
            json!(7),
        ),
        (
            &line("z.test", "01:00:00", "weekly", Some("proved")),
            "/seq",
            json!(7),
        ),
    ];
    for (good, path, value) in changes {
        let mut domains = fold(std::slice::from_ref(&good_add));
        let mut line = good.clone();
        *line.pointer_mut(path).expect("a field") = value;
        let error = domains.add(&line).expect_err("a refusal");
        assert_eq!(error.seq, Some(7), "{line}");
        assert!(error.to_string().starts_with("record line 7: "), "{error}");
    }

    // The lapse is computed, whatever the line says.
    let mut line = good_result.clone();
    line["outputs"]["lapsed"] = json!(true);
    let domains = fold(&[good_add, line]);
    assert!(!domains.get("z.test").expect("a state").lapsed);
}

#[test]
fn times_have_one_form() {
    let time = |text: &str| {
        let mut line = result("00:00:00", "proved");
        line["time"] = json!(text);
        let mut domains = fold(&[add("00:00:00")]);
        domains.add(&line).ok()?;
        domains.get("z.test")?.latest.map(|result| result.time)
    };
    for (text, seconds) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01Z", 1),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("2000-03-01T00:00:00Z", 951_868_800),
        ("2024-02-29T12:34:56Z", 1_709_210_096),
        ("2026-12-31T23:59:59Z", 1_798_761_599),
        ("2027-01-01T00:00:00Z", 1_798_761_600),
    ] {
        assert_eq!(time(text), Some(seconds), "{text}");
    }
    for text in [
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:00:00.5Z",
        "2026-01-01t00:00:00z",
        "2026-01-01 00:00:00Z",
        "+026-01-01T00:00:00Z",
        "",
    ] {
        assert_eq!(time(text), None, "{text}");
    }
}

#[cfg(feature = "test-ranges")]
#[test]
fn a_shorter_interval_lapses_earlier() {
    let mut domains = Domains::with_lapse(std::time::Duration::from_secs(2));
    domains.add(&add("00:00:00")).expect("a good line");
    for (time, state, lapsed) in [
        ("01:00:00", "not_proved", false),
        ("01:00:01", "not_proved", false),
        ("01:00:02", "not_proved", true),
        ("01:00:03", "proved", false),
        ("01:00:04", "not_proved", false),
    ] {
        domains.add(&result(time, state)).expect("a good line");
        let state = domains.get("z.test").expect("a state");
        assert_eq!(state.lapsed, lapsed, "{time}");
    }
}
