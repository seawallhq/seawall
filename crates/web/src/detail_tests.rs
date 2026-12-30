//! The detail of one server and of one check, from lines of a record to the answer.

use evidence::{Event, Kind, State};
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};

use crate::fold::Fold;
use crate::list_tests::{
    BAD, CLEAN, FAILED, HOUR, NOW, ROOT, Record, SCANNED, ago, left_out, scan_without, time,
};
use crate::source::Trouble;
use crate::support::{LOGIN, event, result, run, whole};

/// A check that only the profile `strict` has.
const STRICT: &str = "ssh-gssapi-off";

/// The last line of the check on the server `a`.
fn line_of(record: &Record, check: &str) -> Option<u64> {
    let own = |line: &&Value| {
        let of_plan = line["action"] == "fix_plan";
        line["target"] == "a" && line["outputs"]["check"] == check && !of_plan
    };
    record.lines.iter().rfind(own)?["seq"].as_u64()
}

/// A line about the plan `p-1` on the server `a`. A state of "" makes an `intent` line.
fn fixed(hours: u64, action: &str, state: &str) -> Event {
    let state = State::from_name(state);
    let kind = state.map_or(Kind::Intent, |_| Kind::Outcome);
    event(
        &ago(hours),
        kind,
        action,
        "p-1",
        Some("a"),
        json!({}),
        state,
    )
}

/// A problem, its kept fix, and a check that found the server clean with it.
fn kept_and_clean(record: &mut Record) {
    record.check(&ago(10), &[("a", BAD)]);
    record.fix("a", "p-1", &[(&ago(8), "apply", "applied")]);
    record.check(&ago(6), &[("a", CLEAN)]);
}

/// Each row says what a server is on the screen of one check. The first word is the case, and then
/// come the reason, the hours since the line, and whether the line is old.
///
/// Fault: a server, a check or an area that nobody knows is counted as clean, as gone, or as "no other
/// server has this problem".
#[test]
fn only_a_fresh_clean_line_says_that_a_problem_is_not_there() {
    type Fill = fn(&mut Record);
    let cases: [(&str, &str, Fill, &str); 21] = [
        (
            "a problem",
            LOGIN,
            |r| r.check(&ago(10), &[("a", BAD)]),
            "problem 10",
        ),
        (
            "an old problem goes away",
            LOGIN,
            |r| r.check(&ago(50), &[("a", BAD)]),
            "problem 50 old",
        ),
        (
            "a problem that was found today is not checked since",
            LOGIN,
            |r| {
                r.check(&ago(50), &[("a", CLEAN)]);
                r.retest(&ago(1), "a", &[(LOGIN, "finding")]);
            },
            "problem 1",
        ),
        (
            "a check that failed",
            LOGIN,
            |r| {
                r.check(
                    &ago(3),
                    &[("a", &[(LOGIN, "check_failed"), (ROOT, "clean")])],
                )
            },
            "check_failed read_failed 3",
        ),
        (
            "a check that did not run",
            LOGIN,
            |r| {
                r.check(
                    &ago(3),
                    &[("a", &[(LOGIN, "not_checked"), (ROOT, "clean")])],
                )
            },
            "not_checked helper_too_old 3",
        ),
        (
            "a check outside the profile is gone",
            STRICT,
            |r| r.scope.targets[0].profile = "baseline".to_string(),
            "not_in_profile",
        ),
        (
            "a profile that the library does not have has no check",
            LOGIN,
            |r| r.scope.targets[0].profile = "custom-1".to_string(),
            "no_profile",
        ),
        (
            "older lines",
            LOGIN,
            |r| r.fold = Fold::of_newest(),
            "not_read_yet",
        ),
        ("never checked", LOGIN, |_| {}, "never"),
        (
            "nobody reached the server",
            LOGIN,
            |r| r.check(&ago(2), &[("a", FAILED)]),
            "whole unreachable 2",
        ),
        (
            "a clean line beside a line for the whole server",
            LOGIN,
            |r| r.check(&ago(2), &[("a", &[(LOGIN, "clean"), ("", "unreachable")])]),
            "whole unreachable 2",
        ),
        (
            "a run without a line of the check",
            LOGIN,
            |r| r.check(&ago(2), &[("a", &[(ROOT, "clean")])]),
            "no_line",
        ),
        (
            "the fix was undone after the clean check",
            LOGIN,
            |r| {
                kept_and_clean(r);
                r.add([fixed(3, "reverse", ""), fixed(2, "reverse", "reversed")]);
            },
            "left 6 undone 2",
        ),
        (
            "the reverse failed after the clean check",
            LOGIN,
            |r| {
                kept_and_clean(r);
                r.add([fixed(3, "reverse", ""), fixed(2, "reverse", "failed")]);
            },
            "left 6 leaving 2",
        ),
        (
            "only the start of the reverse has a line",
            LOGIN,
            |r| {
                kept_and_clean(r);
                r.add([fixed(3, "reverse", "")]);
            },
            "left 6 leaving 3",
        ),
        (
            "a re-test of another check comes after the fix was undone",
            LOGIN,
            |r| {
                kept_and_clean(r);
                r.add([fixed(3, "reverse", "reversed")]);
                r.retest(&ago(1), "a", &[(ROOT, "clean")]);
            },
            "left 6 undone 3",
        ),
        (
            "an old clean line",
            LOGIN,
            |r| r.check(&ago(50), &[("a", CLEAN)]),
            "old 50 old",
        ),
        (
            "a clean line from a clock that is wrong",
            LOGIN,
            |r| r.check(&time(NOW + HOUR), &[("a", CLEAN)]),
            "old never old",
        ),
        (
            "a clean line whose time nobody can read",
            LOGIN,
            |r| r.check("yesterday", &[("a", CLEAN)]),
            "old never old",
        ),
        (
            "a fresh line of a re-test over an old run is not known",
            LOGIN,
            |r| {
                r.check(&ago(50), &[("a", CLEAN)]);
                r.retest(&ago(1), "a", &[(LOGIN, "clean")]);
            },
            "clean 1",
        ),
        (
            "a clean line",
            LOGIN,
            |r| r.check(&ago(3), &[("a", CLEAN)]),
            "clean 3",
        ),
    ];
    let hours = |value: &Value| match value["time"].as_u64() {
        Some(time) => ((NOW - time) / HOUR).to_string(),
        None => "never".to_string(),
    };
    for (fault, check, fill, wanted) in cases {
        let mut record = Record::new(&["a", "b"]);
        fill(&mut record);
        record.check(&ago(1), &[("b", &[(LOGIN, "clean"), (STRICT, "clean")])]);

        let own = record.detail("a", Some(check)).unwrap();
        let state = &own["problem"]["standing"];
        let case = state["case"].as_str().unwrap();
        let mut says = case.to_string();
        if let Some(reason) = state["reason"].as_str() {
            says += &format!(" {reason}");
        }
        if state["line"].is_u64() {
            says += &format!(" {}", hours(state));
        }
        if state["old"] == true {
            says += " old";
        }
        if let Some(undone) = state["left"]["undone"].as_bool() {
            let word = if undone { "undone" } else { "leaving" };
            says += &format!(" {word} {}", hours(&state["left"]));
        }
        assert_eq!(says, wanted, "{fault}: {state}");
        match case {
            "whole" => assert!(state["line"].is_u64()),
            "no_line" => assert_eq!(state["run"]["line"], record.seq - 4, "{fault}"),
            _ => assert_eq!(state["line"].as_u64(), line_of(&record, check), "{fault}"),
        }

        // The same server, from the address of another one.
        let other = record.detail("b", Some(check)).unwrap();
        let others = &other["problem"]["others"];
        let group = match case {
            "problem" | "not_in_profile" | "clean" => case,
            _ => "not_known",
        };
        for name in ["problem", "not_known", "not_in_profile", "clean"] {
            let count = u64::from(name == group);
            assert_eq!(others[name]["count"], count, "{fault}: {name}");
        }
        if let Some(server) = others[group]["servers"].get(0) {
            for (key, value) in state.as_object().unwrap() {
                assert_eq!(&server[key], value, "{fault}: {key}");
            }
        }

        // No count and no sign says more than the case. A check without a line is in no count.
        let known = own["problem"]["standing"]["case"] == "clean";
        if matches!(case, "problem" | "check_failed" | "not_checked" | "left") {
            let count = |key: &str| own["count"][key].as_u64().unwrap();
            assert_eq!(count("clean") + 1, count("all"), "{fault}");
        }
        for area in own["areas"].as_array().into_iter().flatten() {
            assert!(
                area["sign"] != "clean" || known || case == "no_line",
                "{fault}: {area}"
            );
        }
        if case == "left" {
            let row = record.row("a");
            let left = if says.contains("undone") {
                "undone"
            } else {
                "leaving"
            };
            assert_eq!(row["left"], left, "{fault}");
            assert_eq!(own["left"]["undone"], left == "undone", "{fault}");
            assert_eq!(own["not_known"]["not_checked"][0]["check"], check);
        }
    }
    let mut record = Record::new(&["a", "b"]);
    record.check(&ago(3), &[("a", CLEAN)]);
    assert_eq!(
        record.detail("a", None).unwrap()["areas"][0]["sign"],
        "clean"
    );
    assert_eq!(record.detail("a", Some("no-such-check")), None);
    assert_eq!(record.detail("c", None), None);

    // The words do not join two clean checks where the lane has a gap, because a reverse failed there.
    let mut record = Record::new(&["a"]);
    kept_and_clean(&mut record);
    record.add([fixed(3, "reverse", ""), fixed(2, "reverse", "failed")]);
    record.check(&ago(1), &[("a", CLEAN)]);
    let answer = record.detail("a", Some(LOGIN)).unwrap();
    for own in [&answer, &answer["problem"]] {
        assert_eq!(history(own), ["clean 1", "clean 1", "kept", "problem 1"]);
    }

    // A re-test between two runs is a look too, at its own place. Without it, or after the second run, the
    // time to the last run is too long.
    for (retest, runs) in [(31, &[61, 1][..]), (49, &[61, 37, 1])] {
        let mut record = Record::new(&["a"]);
        for hours in runs {
            if *hours < retest && record.fold.runs().len() == 1 {
                record.retest(&ago(retest), "a", &[(LOGIN, "clean")]);
            }
            record.check(&ago(*hours), &[("a", CLEAN)]);
        }
        let answer = record.detail("a", Some(LOGIN)).unwrap();
        let looks = runs.len() + 1;
        assert_eq!(history(&answer["problem"]), [format!("clean {looks}")]);
    }
}

/// Fault: a check that ran only because a check of the profile requires it is a problem of the server,
/// or is in one of its numbers, also after a re-test, whose lines name no profile.
#[test]
fn a_required_check_outside_the_profile_is_no_problem_of_the_server() {
    let mut record = Record::new(&["a", "b"]);
    record.scope.targets[0].profile = "baseline".to_string();
    let mut required = result(&ago(3), "check", "r", "a", STRICT, "finding");
    required.outputs["profile"] = json!("requirement");
    let mut waits = result(&ago(3), "check", "r", "a", ROOT, "not_checked");
    waits.outputs["reason"] = json!("requirement_not_met");
    waits.outputs["requirement"] = json!(STRICT);
    record.add([
        run(&ago(3), "check", "r", "started", "baseline", &["a"]),
        result(&ago(3), "check", "r", "a", LOGIN, "clean"),
        required,
        waits,
        run(&ago(3), "check", "r", "complete", "baseline", &["a"]),
    ]);
    for retested in [false, true] {
        if retested {
            record.retest(&ago(2), "a", &[(STRICT, "finding")]);
        }
        let own = record.detail("a", Some(STRICT)).unwrap();
        assert_eq!(own["word"], "clean", "{retested}");
        assert_eq!(own["problems"], json!([]), "{retested}");
        let count = &own["count"];
        assert_eq!((&count["clean"], &count["all"]), (&json!(1), &json!(2)));
        let area = &own["areas"][0];
        let of_area = ["problem", "clean", "not_checked"].map(|word| area[word].as_u64());
        assert_eq!(of_area, [Some(0), Some(1), Some(1)], "{retested}");
        let standing = &own["problem"]["standing"]["case"];
        assert_eq!(standing, "not_in_profile", "{retested}");
    }
}

/// The parts of "What happened here", the newest first.
fn history(own: &Value) -> Vec<String> {
    let parts = own["history"]["parts"].as_array().unwrap().iter();
    let words = parts.map(|part| match part["fix"].as_str() {
        Some(fix) => fix.to_string(),
        None => format!("{} {}", part["word"].as_str().unwrap(), part["checks"]),
    });
    words.collect()
}

/// Fault: a clean result with left-out folders reads like one without, on the page of a server that has a
/// problem too, in the line of a re-test, or where the folders changed. Or the history has a new part although
/// the folders mean the same for a person.
#[test]
fn a_clean_result_says_what_its_scan_left_out() {
    let mut record = left_out();
    let without = |of: &Value| of["without"].as_str().unwrap_or("-").to_string();
    let of = |record: &Record, server: &str| {
        let own = record.detail(server, Some(SCANNED)).unwrap();
        let standing = &own["problem"]["standing"];
        let areas = own["areas"].as_array().unwrap().iter();
        let areas: Vec<_> = areas
            .filter(|area| area["without"].is_string())
            .map(|area| area["area"].as_str().unwrap())
            .collect();
        [
            without(&record.row(server)),
            without(&own),
            format!(
                "{} {}",
                standing["case"].as_str().unwrap(),
                without(standing)
            ),
            areas.join(" "),
        ]
    };
    let same = |text: &str, case: &str, areas: &str| {
        [text, text, &format!("{case} {text}"), areas].map(str::to_string)
    };
    let data = "without /srv/data";
    let both = "without /srv/data, /srv/old";
    assert_eq!(of(&record, "app-01"), same(both, "clean", "files"));
    assert_eq!(of(&record, "db-01"), same(data, "clean", "files"));
    assert_eq!(of(&record, "old-01"), same(data, "old", "files"));
    assert_eq!(of(&record, "web-01"), same("-", "clean", ""));

    let parts = |own: &Value| -> Vec<String> {
        let parts = own["history"]["parts"].as_array().unwrap().iter();
        parts
            .map(|part| format!("{} {}", part["checks"], without(part)))
            .collect()
    };
    let own = record.detail("app-01", Some(SCANNED)).unwrap();
    let want = [format!("2 {both}"), format!("2 {data}")];
    assert_eq!(
        (parts(&own), parts(&own["problem"])),
        (want.to_vec(), want.to_vec())
    );

    let others = &record.detail("web-01", Some(SCANNED)).unwrap()["problem"]["others"];
    let clean = &others["clean"];
    assert_eq!(
        (&clean["count"], &clean["with_left_out"]),
        (&json!(2), &json!(2))
    );
    assert_eq!(without(&others["not_known"]["servers"][0]), data);

    // The line of a re-test takes the place of the older one, with its folders.
    for (server, folders, text) in [("db-01", "", "-"), ("web-01", "/net", "without /net")] {
        let mut line = result(&ago(0), "retest", "t", server, SCANNED, "clean");
        line.outputs["results"] = scan_without(folders);
        record.add([
            run(&ago(0), "retest", "t", "started", "", &[server]),
            line,
            run(&ago(0), "retest", "t", "complete", "", &[server]),
        ]);
        let areas = if folders.is_empty() { "" } else { "files" };
        assert_eq!(of(&record, server), same(text, "clean", areas));
    }

    // Another order, or another snap, is the same for a person. An excluded path, also of a snap, the first
    // folder or none at all is not.
    for folders in [
        "/srv/old /srv/data",
        "/srv/data /srv/old mounts /snap/core/1",
        "/srv/data /srv/old mounts /snap/core/2",
        "/srv/data /srv/old /snap/core/2 mounts /snap/core/2",
        " mounts /snap/core/2",
        " mounts /snap/core/3",
        "",
    ] {
        let scan = format!("scan {folders}");
        record.look(0, "app-01", true, &[(SCANNED, "clean", &[], &scan)]);
    }
    let history_is = |record: &Record, want: &[String]| {
        let own = record.detail("app-01", Some(SCANNED)).unwrap();
        let both = (parts(&own), parts(&own["problem"]));
        assert_eq!(both, (want.to_vec(), want.to_vec()));
    };
    let want = [
        "1 -".to_string(),
        "2 without /snap/core/3".to_string(),
        format!("1 {both}, /snap/core/2"),
        format!("5 {both}, /snap/core/2"),
        format!("2 {data}"),
    ];
    history_is(&record, &want);

    // The time between two looks is too long for one part, and each part names its own snap.
    let mut record = Record::new(&["app-01"]);
    for (hours, scan) in [
        (60, "scan  mounts /snap/core/1"),
        (1, "scan  mounts /snap/core/2"),
    ] {
        record.look(hours, "app-01", true, &[(SCANNED, "clean", &[], scan)]);
    }
    history_is(
        &record,
        &["1 without /snap/core/2", "1 without /snap/core/1"].map(str::to_string),
    );
}

/// A `read` line of the run `r`.
fn read(server: &str, corr: &str, fact: &str, value: &str) -> Event {
    let outputs = json!({"fact": fact, "argument": null, "status": "complete", "value": value});
    event(
        &ago(5),
        Kind::Read,
        "check",
        corr,
        Some(server),
        outputs,
        None,
    )
}

/// A server with a problem whose values are in `read` lines, a re-test, an old line that names no
/// reads, a kept fix, and other servers of each kind.
fn many() -> Record {
    let mut record = Record::new(&["a", "b", "c", "d", "e"]);
    record.check(&ago(80), &[("a", BAD), ("b", BAD), ("e", CLEAN)]);
    record.check(&ago(20), &[("a", CLEAN), ("b", BAD), ("d", FAILED)]);
    record.fix("b", "p-1", &[(&ago(15), "apply", "applied")]);
    record.add([run(&ago(5), "check", "r", "started", "strict", &["a", "c"])]);
    record.add([read("a", "r", "os_release", "debian 13")]);
    record.add([read("a", "r", "sshd_config", "yes\nno")]);
    record.add([read("c", "r", "sshd_config", "a value of c")]);
    let first = record.seq - 2;
    let mut login = result(&ago(5), "check", "r", "a", LOGIN, "finding");
    login.outputs["reads"] = json!([first, first + 1]);
    let mut root = result(&ago(5), "check", "r", "a", ROOT, "check_failed");
    // The last one is a line of the server c.
    root.outputs["reads"] = json!([first, first + 2]);
    let mut empty = result(&ago(5), "check", "r", "a", STRICT, "not_checked");
    empty.outputs["os_release"] = json!("debian 13");
    let beside = whole(&ago(5), "check", "r", "c", "refused", "host_key_mismatch");
    record.add([login, root, empty, beside]);
    record.add([run(
        &ago(4),
        "check",
        "r",
        "complete",
        "strict",
        &["a", "c"],
    )]);
    record.retest(&ago(3), "a", &[(LOGIN, "finding")]);
    record.fix("a", "p-2", &[(&ago(2), "apply", "applied")]);
    record.add([
        run(&ago(1), "retest", "x", "started", "", &["a"]),
        whole(&ago(1), "retest", "x", "a", "check_failed", "unreachable"),
        run(&ago(1), "retest", "x", "complete", "", &["a"]),
    ]);
    record
}

/// Looks up each `line` of the answer in the record, with the fact beside it.
fn look_up(record: &Record, value: &Value, server: &str, path: &str, seen: &mut Vec<String>) {
    /// The keys whose value is a fact, or a list of facts.
    const FACTS: [&str; 26] = [
        "address",
        "all",
        "areas",
        "clean",
        "count",
        "explained",
        "failed",
        "first",
        "first_look",
        "fix",
        "last",
        "last_run",
        "left",
        "looked",
        "not_checked",
        "not_in_profile",
        "not_needed",
        "only",
        "problems",
        "servers",
        "since",
        "standing",
        "system",
        "tried",
        "values",
        "whole_line",
    ];
    let key = path.rsplit('.').next().unwrap();
    match value {
        Value::Array(values) => {
            for value in values {
                look_up(record, value, server, path, seen);
            }
        }
        Value::Object(fields) => {
            let server = fields.get("name").and_then(Value::as_str).unwrap_or(server);
            let has = |key: &str| fields.get(key).is_some_and(|value| !value.is_null());
            // The areas of the first look have the source of the whole look.
            if FACTS.contains(&key) && !path.contains(".first_look.") {
                assert!(
                    has("line") != has("from"),
                    "{path} names no source: {value}"
                );
                seen.push(key.to_string());
            }
            for key in ["line", "last_line"] {
                let Some(seq) = fields.get(key).and_then(Value::as_u64) else {
                    continue;
                };
                let line = &record.lines[usize::try_from(seq).unwrap() - 1];
                if has("run_end") {
                    assert_eq!(line["outputs"]["phase"], "complete", "{path}");
                    let on = line["outputs"]["targets"].as_array().unwrap();
                    assert!(on.contains(&json!(server)), "{path}: {line}");
                } else {
                    // The count of the other servers that are clean has a line of each end alone.
                    let own = line["target"] == server || path.ends_with(".others.clean");
                    assert!(own, "{path}: {value} is {line}");
                }
                if key == "line" {
                    assert_fact(value, line, path);
                }
            }
            for (key, value) in fields {
                look_up(record, value, server, &format!("{path}.{key}"), seen);
            }
        }
        _ => {}
    }
}

/// The line holds what the fact says.
fn assert_fact(fact: &Value, line: &Value, path: &str) {
    let outputs = &line["outputs"];
    if let Some(time) = fact["time"].as_u64() {
        assert_eq!(
            parse_utc(line["time"].as_str().unwrap()),
            Ok(time),
            "{path}"
        );
    }
    if let Some(check) = fact["check"]
        .as_str()
        .filter(|_| fact.get("fix").is_none_or(|fix| !fix.is_string()))
    {
        assert_eq!(outputs["check"], check, "{path}");
    }
    let state = match fact["word"].as_str().or(fact["case"].as_str()) {
        Some("problem") => Some("finding"),
        Some(word @ ("check_failed" | "not_checked" | "clean")) => Some(word),
        Some("old" | "left") => Some("clean"),
        _ => None,
    };
    if let Some(state) = state {
        assert_eq!(line["state"], state, "{path}");
    }
    if let Some(reason) = fact["reason"].as_str() {
        assert_eq!(outputs["reason"], reason, "{path}");
    }
    let fix = fact["fix"].as_str().or(fact["kind"].as_str());
    if let Some(fix) = fix {
        let wanted = match fix {
            "kept" => ("apply", "applied"),
            _ => ("reverse", "reversed"),
        };
        let own = (
            line["action"].as_str().unwrap(),
            line["state"].as_str().unwrap(),
        );
        assert_eq!(own, wanted, "{path}");
    }
}

/// Fault: a fact names a wrong line or none, or shows the value of another server.
#[test]
fn each_fact_names_its_line() {
    let record = many();
    let mut seen = Vec::new();
    for (server, check) in [
        ("a", Some(LOGIN)),
        ("a", Some(ROOT)),
        ("a", Some(STRICT)),
        ("b", Some(LOGIN)),
        ("c", Some(LOGIN)),
        ("d", Some(LOGIN)),
        ("e", Some(LOGIN)),
    ] {
        let answer = record.detail(server, check).unwrap();
        look_up(&record, &answer, server, "", &mut seen);
    }
    let never = Record::new(&["n"]);
    let answer = never.detail("n", Some(LOGIN)).unwrap();
    look_up(&never, &answer, "n", "", &mut seen);
    let mut left = Record::new(&["a"]);
    kept_and_clean(&mut left);
    left.add([fixed(3, "reverse", "reversed")]);
    let answer = left.detail("a", Some(LOGIN)).unwrap();
    look_up(&left, &answer, "a", "", &mut seen);
    // The walk met each kind of fact that has a line of its own.
    for key in [
        "since",
        "fix",
        "left",
        "whole_line",
        "last_run",
        "looked",
        "tried",
        "system",
        "first",
        "last",
        "standing",
        "servers",
        "areas",
        "problems",
        "failed",
        "not_checked",
        "first_look",
    ] {
        assert!(seen.iter().any(|own| own == key), "{key}");
    }

    let values = |server: &str, check: &str| {
        record.detail(server, Some(check)).unwrap()["problem"]["values"].clone()
    };
    let text = |values: &Value| {
        let all = values["all"].as_array().unwrap().iter();
        let all = all.map(|v| (v["line"].as_u64().unwrap(), v["text"].clone()));
        all.collect::<Vec<_>>()
    };
    // The newest line of LOGIN is the one of the re-test, which names no reads.
    let login = line_of(&record, LOGIN).unwrap();
    assert_eq!(text(&values("a", LOGIN)), [(login, json!(["read-value"]))]);
    // One of the reads of ROOT is a line of another server, so no value comes from the reads.
    let root = line_of(&record, ROOT).unwrap();
    assert_eq!(text(&values("a", ROOT)), [(root, json!(["read-value"]))]);

    // Before the re-test, the values of LOGIN are in the lines of its reads.
    let mut before = Record::new(&["a", "b", "c", "d", "e"]);
    for line in &record.lines[..usize::try_from(root).unwrap() + 4] {
        before.fold.line(line);
        before.lines.push(line.clone());
    }
    let answer = before.detail("a", Some(LOGIN)).unwrap();
    assert_eq!(
        text(&answer["problem"]["values"]),
        [(root - 3, json!(["yes", "no"]))]
    );
    assert_eq!(answer["system"]["text"], "debian 13");

    // Without the lines, the states stay and the values do not.
    let (mut answer, needs) = record.states("a", Some(LOGIN)).unwrap();
    let states = answer.clone();
    needs
        .fill(&mut answer, |_, _| {
            Err(Trouble::Unreadable("no".to_string()))
        })
        .unwrap();
    assert_eq!(answer["system"]["unread"], true);
    assert_eq!(answer["problem"]["values"]["unread"], true);
    assert_eq!(answer["problem"]["standing"], states["problem"]["standing"]);
    // When a line is another one than before, there is no answer.
    assert!(
        needs
            .fill(&mut answer, |_, _| Err(Trouble::Reading))
            .is_err()
    );
}
