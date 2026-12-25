//! `discover`: starts a passive run of one domain in the gateway, which checks the proof of the domain
//! and then its mail and DNS settings.
//!
//! The gateway answers at once, and the command prints `run: <id>`. With `--wait` it follows the
//! record and prints `<target> <check> <state> [<reason>]` for each check of the run, and
//! `outcome: <state>` when the run has ended. It opens the record before it sends the request, so it
//! starts no run that it cannot follow. An interrupted command leaves the run going.
//!
//! The exit code is 0 without `--wait` when the run started. With it, the run must also be
//! `completed` with at least one check, and every check `clean`.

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
        match tail.lines_of(id) {
            Ok(lines) => run.take(lines, &mut print),
            Err(e) => break Err(e),
        }
        let left = end.map_or(poll, |end| end.saturating_duration_since(Instant::now()));
        if run.outcome.is_some() || left.is_zero() {
            break Ok(());
        }
        thread::sleep(poll.min(left));
    };
    let fingerprint = tail.fingerprint().or(fingerprint);
    fields.push(("checks", Value::from(run.checks.clone())));
    fields.push(("outcome", json!(run.outcome)));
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
}

impl Run {
    /// Takes the next lines of the run and prints those that the command shows.
    fn take(&mut self, lines: Vec<Value>, print: &mut impl FnMut(&str)) {
        for mut line in lines {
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
                    print(&check_line(&check));
                    self.checks.push(check);
                }
                "refusal" => self.refusal = Some(outputs),
                "outcome" => {
                    print(&format!("outcome: {state}"));
                    self.outcome = Some(state);
                }
                _ => {}
            }
        }
    }

    fn is_clean(&self) -> bool {
        self.outcome.as_deref() == Some("completed")
            && !self.checks.is_empty()
            && self.checks.iter().all(|check| check["state"] == "clean")
    }
}

/// The record from its last file on.
struct Tail {
    record: PathBuf,
    follower: Follower,
    /// The `seq` of the last line of the run that was read, and 0 before the first one.
    last: u64,
}

impl Tail {
    fn open(record: &Path) -> Result<Tail, evidence::Error> {
        let mut follower = Follower::open(record)?;
        let files = follower.files();
        follower.check(files.saturating_sub(1)..files, |_| None::<()>)?;
        Ok(Tail {
            record: record.to_path_buf(),
            follower,
            last: 0,
        })
    }

    /// The new lines of the run, in order. When something that was read before is another now, such
    /// as a line that the gateway took back, it reads the whole record again.
    fn lines_of(&mut self, run: &str) -> Result<Vec<Value>, evidence::Error> {
        let last = self.last;
        let new = |line: &Value| {
            let is_new = line["corr"] == run && line["seq"].as_u64() > Some(last);
            is_new.then(|| line.clone())
        };
        let lines = match self.follower.poll(new)? {
            News::Lines(lines) => lines,
            News::Again => {
                let mut follower = Follower::open(&self.record)?;
                let mut lines = Vec::new();
                for file in 0..follower.files() {
                    lines.extend(follower.check(file..file + 1, new)?);
                }
                self.follower = follower;
                lines
            }
        };
        if let Some(seq) = lines.last().and_then(|line| line["seq"].as_u64()) {
            self.last = seq;
        }
        Ok(lines)
    }

    /// The fingerprint of the last line of the run that was read.
    fn fingerprint(&self) -> Option<String> {
        if self.last == 0 {
            return None;
        }
        self.follower.fingerprint_at(self.last).ok().flatten()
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
            let checks = printed.iter().filter(|line| line.starts_with("a.example "));
            assert_eq!(json["checks"].as_array().unwrap().len(), checks.count());
        }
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
