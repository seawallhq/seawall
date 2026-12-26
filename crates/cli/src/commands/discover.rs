//! `discover`: starts a passive run of one domain in the gateway, which checks the proof of the domain,
//! then its mail and DNS settings, and then searches for its hosts.
//!
//! The gateway answers at once, and the command prints `run: <id>`. With `--wait` it follows the
//! record and prints `<target> <check> <state> [<reason>]` for each check of the run. When the run has
//! ended, it prints the state of each certificate source, the counts of the hosts, a time cut and
//! `outcome: <state>`. `domain hosts` lists the hosts. It opens the record before it sends the request, so it
//! starts no run that it cannot follow. An interrupted command leaves the run going.
//!
//! The exit code is 0 without `--wait` when the run started. With it, the run must also be
//! `completed` in its time with at least one check, and every check `clean`. A certificate source that
//! failed does not change it.

use std::mem;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use domain::runs::valid_run_id;
use evidence::{Follower, News};
use serde_json::{Value, json};

use crate::commands::check::check_line;
use crate::gateway::{Limits, ask_map, refusal, request, response_fingerprint, str_of};
use crate::output::{Outcome, print_line};
use crate::record::{record_failure, record_reason};

/// The gateway asks the lookup service whether it answers before it starts the run, and that can take
/// 90 seconds.
const START_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(120),
    max_response: 64 * 1024,
    timeout_hint: "The gateway can still have started the run. The record then has its id, as the \
                   corr of the intent line with action run",
};

/// The pause between two reads of the record.
const POLL: Duration = Duration::from_secs(2);

/// What `--wait` can still say about a run whose end it did not see.
const TIMEOUT_DETAIL: &str = "the record holds the lines that the run has written so far";

/// Runs the command. With `record`, it waits for the end of the run in that record folder.
pub(crate) fn discover(
    socket: &Path,
    domain: &str,
    record: Option<&Path>,
    as_json: bool,
) -> Outcome {
    let print = |line: &str| {
        if !as_json {
            print_line(line);
        }
    };
    discover_with(socket, domain, record, POLL, print)
}

fn discover_with(
    socket: &Path,
    domain: &str,
    record: Option<&Path>,
    poll: Duration,
    mut print: impl FnMut(&str),
) -> Outcome {
    let tail = match record.map(Tail::open).transpose() {
        Ok(tail) => tail,
        Err(e) => return record_failure(&e),
    };
    let fields = vec![("domain", Value::from(domain))];
    let answer = match ask_map(socket, request("discover", fields), &START_LIMITS) {
        Ok(answer) => answer,
        Err(outcome) => return outcome,
    };
    let asked = Instant::now();
    if let Some(outcome) = refusal(&answer, "discover") {
        return outcome;
    }
    let id = str_of(answer.get("run"));
    let seconds = answer.get("wait_seconds").and_then(Value::as_u64);
    let (true, Some(seconds)) = (valid_run_id(id), seconds) else {
        let detail = "the answer to discover has no run id or no wait_seconds";
        return Outcome::failure("bad_response", detail.into(), None);
    };
    print(&format!("run: {id}"));
    let mut fields = vec![
        ("run", Value::from(id)),
        ("wait_seconds", Value::from(seconds)),
    ];
    let fingerprint = response_fingerprint(&answer);
    let Some(mut tail) = tail else {
        return Outcome::success(fields, Vec::new(), fingerprint);
    };

    let mut run = Run::default();
    // The answer of the gateway bounds the wait, so a number that no clock holds waits for ever.
    let end = asked.checked_add(Duration::from_secs(seconds));
    let read = loop {
        if let Err(e) = tail.read(id, &mut run, &mut print) {
            break Err(e);
        }
        let left = end.map_or(poll, |end| end.saturating_duration_since(Instant::now()));
        if run.outcome.is_some() || left.is_zero() {
            break Ok(());
        }
        thread::sleep(poll.min(left));
    };
    let fingerprint = run
        .last
        .and_then(|seq| tail.fingerprint(seq))
        .or(fingerprint);
    fields.push(("checks", Value::from(run.checks.clone())));
    fields.push(("outcome", json!(run.outcome)));
    fields.push(("result", json!(run.result)));
    let mut outcome = Outcome::success(fields, Vec::new(), fingerprint);
    let mut fail = |error: &str, detail: Option<&str>, text: String| {
        outcome.json.insert("ok".into(), Value::Bool(false));
        outcome.json.insert("error".into(), Value::from(error));
        outcome.json.insert("detail".into(), json!(detail));
        outcome.error_text = Some(text);
    };
    match (&read, run.outcome.as_deref(), &run.refusal) {
        (Err(e), ..) => {
            let (reason, detail) = (record_reason(e), e.to_string());
            let text = format!("{reason}: {detail}. The run {id} can still be going");
            fail(reason, Some(&detail), text);
        }
        (Ok(()), None, _) => {
            let text = format!(
                "wait_timeout: run {id} has no outcome after {seconds} seconds\ndetail: {TIMEOUT_DETAIL}"
            );
            fail("wait_timeout", Some(TIMEOUT_DETAIL), text);
        }
        // The run dropped its domain, for a reason that is a word of the gateway.
        (Ok(()), Some("completed"), Some(refused)) => {
            let reason = str_of(refused.get("reason"));
            let detail = refused.get("detail").and_then(Value::as_str);
            fail(
                reason,
                detail,
                format!("the domain was not checked: {reason}"),
            );
        }
        (Ok(()), Some("completed"), None) if run.is_cut() => {
            outcome.error_text = Some(format!(
                "the time of the run {id} ended before it was complete"
            ));
        }
        (Ok(()), Some("completed"), None) => {}
        (Ok(()), Some(state), _) => {
            outcome.error_text = Some(format!("the run {id} is {state}"));
        }
    }
    outcome.code = u8::from(read.is_err() || !run.is_clean());
    outcome
}

/// What the record says about the run so far.
#[derive(Default)]
struct Run {
    checks: Vec<Value>,
    /// The `outputs` of the `refusal` line of the domain.
    refusal: Option<Value>,
    /// The state of the `outcome` line.
    outcome: Option<String>,
    /// The entry of the domain in the `outcome` line.
    result: Option<Value>,
    /// The `seq` of the last line.
    last: Option<u64>,
    /// What the command printed.
    printed: Vec<String>,
}

impl Run {
    /// Forgets the lines of the run, but not what the command printed.
    fn forget(&mut self) {
        *self = Run {
            printed: mem::take(&mut self.printed),
            ..Run::default()
        };
    }

    /// Takes the next lines of the run and prints those that the command shows, each text once.
    fn take(&mut self, lines: Vec<Value>, print: &mut impl FnMut(&str)) {
        let printed = &mut self.printed;
        let mut show = |text: String| {
            if !printed.contains(&text) {
                print(&text);
                printed.push(text);
            }
        };
        for mut line in lines {
            self.last = line["seq"].as_u64().or(self.last);
            let state = str_of(line.get("state")).to_owned();
            let mut outputs = line["outputs"].take();
            match str_of(line.get("kind")) {
                "check" => {
                    let check = json!({
                        "target": line["target"],
                        "check": outputs["check"],
                        "state": state,
                        "reason": outputs["reason"],
                        "results": outputs["results"].take(),
                    });
                    show(check_line(&check));
                    self.checks.push(check);
                }
                "refusal" => self.refusal = Some(outputs),
                "outcome" => {
                    let entry = outputs.pointer_mut("/domains/0").map(Value::take);
                    entry.iter().flat_map(result_lines).for_each(&mut show);
                    self.result = entry;
                    show(format!("outcome: {state}"));
                    self.outcome = Some(state);
                }
                _ => {}
            }
        }
    }

    /// Whether the time ended before every answer was there and every line of a host was written.
    fn is_cut(&self) -> bool {
        let result = self.result.as_ref();
        result.is_some_and(|result| !result["truncated"].is_null())
    }

    fn is_clean(&self) -> bool {
        self.outcome.as_deref() == Some("completed")
            && !self.is_cut()
            && !self.checks.is_empty()
            && self.checks.iter().all(|check| check["state"] == "clean")
    }
}

/// The lines about the entry of a domain in the `outcome` line. A run without a whole search has none
/// about sources and hosts.
fn result_lines(entry: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    for source in ["crt.sh", "certspotter"] {
        let of = &entry["ct"][source];
        let Some(state) = of["state"].as_str() else {
            continue;
        };
        let words = [&of["reason"], &of["truncated"]];
        let words: String = words
            .into_iter()
            .filter_map(Value::as_str)
            .map(|word| format!(" {word}"))
            .collect();
        let names = match state {
            "off" => String::new(),
            _ => format!(", {} names", of["names"]),
        };
        lines.push(format!("{source}: {state}{words}{names}"));
    }
    if let Some(hosts) = entry["hosts"].as_object() {
        let counts = ["found", "new", "changed", "gone", "unanswered"];
        let count = |word| Some(format!("{} {word}", hosts.get(word)?));
        let counts: Vec<String> = counts.into_iter().filter_map(count).collect();
        lines.push(format!("hosts: {}", counts.join(", ")));
    }
    if let Some(word) = entry["truncated"].as_str() {
        lines.push(format!("truncated: {word}"));
    }
    lines
}

/// The record from its last file on.
struct Tail {
    record: PathBuf,
    follower: Follower,
}

impl Tail {
    fn open(record: &Path) -> Result<Tail, evidence::Error> {
        let mut follower = Follower::open(record)?;
        let files = follower.files();
        follower.check(files.saturating_sub(1)..files, |_| None::<()>)?;
        Ok(Tail {
            record: record.to_path_buf(),
            follower,
        })
    }

    /// Reads the new lines of the run with this id into `run`. When something that was read before is
    /// another now, such as a line that the gateway took back, it reads the whole record again and
    /// `run` starts again.
    fn read(
        &mut self,
        id: &str,
        run: &mut Run,
        print: &mut impl FnMut(&str),
    ) -> Result<(), evidence::Error> {
        let of_run = |line: &Value| (line["corr"] == id).then(|| line.clone());
        let lines = match self.follower.poll(of_run)? {
            News::Lines(lines) => lines,
            News::Again => {
                let mut follower = Follower::open(&self.record)?;
                let mut lines = Vec::new();
                for file in 0..follower.files() {
                    lines.extend(follower.check(file..file + 1, of_run)?);
                }
                self.follower = follower;
                run.forget();
                lines
            }
        };
        run.take(lines, print);
        Ok(())
    }

    /// The fingerprint of the line with this `seq`, if it was read.
    fn fingerprint(&self, seq: u64) -> Option<String> {
        self.follower.fingerprint_at(seq).ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    use evidence::{Event, Kind, State, VERSION, Writer};

    const RUN: &str = "r0123456789abcdef";
    const OTHER: &str = "rfedcba9876543210";
    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A line of a run about `a.example`.
    fn line(run: &str, kind: Kind, state: Option<State>, outputs: Value) -> Event {
        Event {
            version: VERSION,
            installation: "test-install".into(),
            time: "2026-12-23T09:00:00Z".into(),
            corr: Some(run.into()),
            kind,
            component: Some("gateway".into()),
            target: Some("a.example".into()),
            action: Some("run".into()),
            inputs: json!({}),
            outputs,
            state,
        }
    }

    fn check(run: &str, id: &str, state: State, reason: Option<&str>) -> Event {
        let outputs = json!({ "check": id, "reason": reason, "results": [] });
        line(run, Kind::Check, Some(state), outputs)
    }

    fn outcome(run: &str, state: State) -> Event {
        line(run, Kind::Outcome, Some(state), json!({}))
    }

    /// Runs the command against a gateway that writes these lines when the request arrives, and then
    /// answers with a run that has this time. It gives the outcome, the printed lines and the
    /// fingerprints of the written lines. The record is in files of at most 600 bytes.
    fn follow(name: &str, events: &[Event], seconds: u64) -> (Outcome, Vec<String>, Vec<String>) {
        let dir = std::env::temp_dir().join(format!("dsc-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let record = dir.join("record");
        // The run goes over more than one file.
        let mut writer = Writer::open(&record, 600).unwrap();
        writer.append(&outcome(OTHER, State::Completed)).unwrap();
        let socket = dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut printed = Vec::new();
        let (found, fingerprints) = thread::scope(|scope| {
            let gateway = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut asked = String::new();
                BufReader::new(&stream).read_line(&mut asked).unwrap();
                let asked: Value = serde_json::from_str(&asked).unwrap();
                assert_eq!(asked, json!({ "op": "discover", "domain": "a.example" }));
                let lines = events.iter().map(|event| writer.append(event).unwrap());
                let lines: Vec<String> = lines.collect();
                let answer =
                    json!({ "ok": true, "run": RUN, "wait_seconds": seconds, "fingerprint": FP });
                (&stream)
                    .write_all(format!("{answer}\n").as_bytes())
                    .unwrap();
                lines
            });
            let print = |line: &str| printed.push(line.to_owned());
            let poll = Duration::from_millis(10);
            let found = discover_with(&socket, "a.example", Some(&record), poll, print);
            (found, gateway.join().unwrap())
        });
        fs::remove_dir_all(dir).unwrap();
        (found, printed, fingerprints)
    }

    #[test]
    fn the_ends_of_discover() {
        let clean = || check(RUN, "spf-missing", State::Clean, None);
        let refused = |reason: &str| {
            let outputs = json!({ "reason": reason, "detail": null });
            line(RUN, Kind::Refusal, None, outputs)
        };
        let timeout = format!(
            "wait_timeout: run {RUN} has no outcome after 0 seconds\ndetail: {TIMEOUT_DETAIL}"
        );
        // The outcome of a run with a search. Its time was cut, or Cert Spotter failed.
        let searched = |truncated: Option<&str>| {
            let entry = json!({
                "domain": "a.example",
                "truncated": truncated,
                "ct": {
                    "crt.sh": { "state": "ok", "reason": null, "truncated": "names", "names": 12 },
                    "certspotter": match truncated {
                        Some(_) => json!({
                            "state": "off", "reason": null, "truncated": null, "names": 0,
                        }),
                        None => json!({
                            "state": "failed", "reason": "http_503", "truncated": null, "names": 3,
                        }),
                    },
                },
                "wildcard_dns": null,
                "wildcard_reason": null,
                "hosts": { "found": 5, "new": 4, "changed": 3, "gone": 2, "unanswered": 1 },
            });
            let outputs = json!({ "domains": [entry] });
            line(RUN, Kind::Outcome, Some(State::Completed), outputs)
        };
        // The events, the printed lines after the run id, the error and its text, the exit code and
        // the event whose fingerprint is the last line.
        for (name, events, expected, error, text, code, last) in [
            (
                "clean",
                vec![
                    // Lines of another run stand between those of this one.
                    check(OTHER, "caa-missing", State::Finding, None),
                    clean(),
                    outcome(OTHER, State::Failed),
                    check(RUN, "caa-missing", State::Clean, None),
                    outcome(RUN, State::Completed),
                    check(OTHER, "caa-missing", State::Finding, None),
                ],
                vec![
                    "a.example spf-missing clean",
                    "a.example caa-missing clean",
                    "outcome: completed",
                ],
                None,
                None,
                0,
                Some(4),
            ),
            (
                "finding",
                vec![
                    clean(),
                    check(RUN, "caa-missing", State::CheckFailed, Some("timeout")),
                    outcome(RUN, State::Completed),
                ],
                vec![
                    "a.example spf-missing clean",
                    "a.example caa-missing check_failed timeout",
                    "outcome: completed",
                ],
                None,
                None,
                1,
                Some(2),
            ),
            (
                "source",
                vec![clean(), searched(None)],
                vec![
                    "a.example spf-missing clean",
                    "crt.sh: ok names, 12 names",
                    "certspotter: failed http_503, 3 names",
                    "hosts: 5 found, 4 new, 3 changed, 2 gone, 1 unanswered",
                    "outcome: completed",
                ],
                None,
                None,
                0,
                Some(1),
            ),
            (
                "cut",
                vec![clean(), searched(Some("time"))],
                vec![
                    "a.example spf-missing clean",
                    "crt.sh: ok names, 12 names",
                    "certspotter: off",
                    "hosts: 5 found, 4 new, 3 changed, 2 gone, 1 unanswered",
                    "truncated: time",
                    "outcome: completed",
                ],
                None,
                Some(format!(
                    "the time of the run {RUN} ended before it was complete"
                )),
                1,
                Some(1),
            ),
            (
                "stopped",
                vec![clean(), outcome(RUN, State::Stopped)],
                vec!["a.example spf-missing clean", "outcome: stopped"],
                None,
                Some(format!("the run {RUN} is stopped")),
                1,
                Some(1),
            ),
            (
                "refused",
                vec![refused("not_proved"), outcome(RUN, State::Completed)],
                vec!["outcome: completed"],
                Some("not_proved"),
                Some("the domain was not checked: not_proved".into()),
                1,
                Some(1),
            ),
            (
                "timeout",
                vec![clean()],
                vec!["a.example spf-missing clean"],
                Some("wait_timeout"),
                Some(timeout.clone()),
                1,
                Some(0),
            ),
            (
                "no-line",
                vec![],
                vec![],
                Some("wait_timeout"),
                Some(timeout),
                1,
                None,
            ),
        ] {
            let seconds = if error == Some("wait_timeout") { 0 } else { 60 };
            let (found, printed, fingerprints) = follow(name, &events, seconds);
            assert_eq!(printed[0], format!("run: {RUN}"), "{name}");
            assert_eq!(printed[1..], expected, "{name}");
            assert!(found.lines.is_empty());
            assert_eq!(found.error_text, text, "{name}");
            assert_eq!(found.code, code, "{name}");
            let fingerprint = last.map_or(FP, |at: usize| &fingerprints[at]);
            assert_eq!(found.fingerprint.as_deref(), Some(fingerprint), "{name}");

            let json: Value = serde_json::from_str(&found.json_line()).unwrap();
            assert_eq!(json["ok"], error.is_none(), "{name}");
            assert_eq!(json["error"], json!(error), "{name}");
            assert_eq!(
                (&json["run"], &json["wait_seconds"]),
                (&json!(RUN), &json!(seconds))
            );
            let end = printed
                .last()
                .and_then(|line| line.strip_prefix("outcome: "));
            assert_eq!(json["outcome"], json!(end), "{name}");
            let entry = events.last().map(|event| &event.outputs["domains"][0]);
            assert_eq!(&json["result"], entry.unwrap_or(&Value::Null), "{name}");
            let checks = printed.iter().filter(|line| line.starts_with("a.example "));
            assert_eq!(json["checks"].as_array().unwrap().len(), checks.count());
        }
    }

    /// The gateway takes back a line that it could not write to the disk, and the next line gets its
    /// `seq`. A reader can have seen the first one.
    #[test]
    fn a_line_that_was_taken_back_does_not_hide_the_next_one() {
        let dir = std::env::temp_dir().join(format!("dsc-{}-back", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut writer = Writer::open(&dir, 1 << 20).unwrap();
        writer.append(&outcome(OTHER, State::Completed)).unwrap();
        let mut tail = Tail::open(&dir).unwrap();
        let clean = check(RUN, "spf-missing", State::Clean, None);
        writer.append(&clean).unwrap();
        let path = dir.join("evidence-000001.jsonl");
        let kept = fs::metadata(&path).unwrap().len();
        let lost = check(RUN, "caa-missing", State::Clean, None);
        writer.append(&lost).unwrap();
        drop(writer);

        let mut run = Run::default();
        let mut printed = Vec::new();
        let mut print = |line: &str| printed.push(line.to_owned());
        tail.read(RUN, &mut run, &mut print).unwrap();
        assert_eq!(run.checks.len(), 2);
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_len(kept).unwrap();
        let mut writer = Writer::open(&dir, 1 << 20).unwrap();
        let end = writer.append(&outcome(RUN, State::Failed)).unwrap();
        tail.read(RUN, &mut run, &mut print).unwrap();
        assert_eq!(run.outcome.as_deref(), Some("failed"));
        assert_eq!(run.checks.len(), 1);
        assert_eq!(tail.fingerprint(run.last.unwrap()), Some(end));
        let expected = [
            "a.example spf-missing clean",
            "a.example caa-missing clean",
            "outcome: failed",
        ];
        assert_eq!(printed, expected);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A record that cannot be read starts no run.
    #[test]
    fn a_record_that_cannot_be_read_sends_no_request() {
        let dir = std::env::temp_dir().join(format!("dsc-{}-none", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let socket = dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let record = dir.join("record");
        let printed = AtomicBool::new(false);
        let print = |_: &str| printed.store(true, Ordering::Relaxed);
        let found = discover_with(&socket, "a.example", Some(&record), POLL, print);
        assert_eq!(found.code, 1);
        assert_eq!(found.json["error"], evidence_reason(&record));
        assert!(!printed.load(Ordering::Relaxed));
        assert!(listener.accept().is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    fn evidence_reason(record: &Path) -> &'static str {
        Follower::open(record).unwrap_err().reason()
    }
}
