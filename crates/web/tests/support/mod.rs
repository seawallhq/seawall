//! Lines of a record for the tests: runs, results of checks and lines of plans, as the gateway writes
//! them.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::{Event, Kind, State, VERSION, Writer};
use serde_json::{Map, Value, json};
use web::Fold;

pub const LOGIN: &str = "ssh-password-login";
pub const ROOT: &str = "ssh-root-login";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A folder of its own under the system temporary folder, removed when the test ends.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("web-tests-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    /// The record directory inside the folder.
    pub fn record(&self) -> PathBuf {
        self.0.join("record")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The identity of the machine behind a server's name in the tests.
pub fn identity(server: &str) -> Value {
    json!({ "host": server, "port": 22, "host_key": "SHA256:a" })
}

/// An event of the gateway.
pub fn event(
    time: &str,
    kind: Kind,
    action: &str,
    corr: &str,
    target: Option<&str>,
    outputs: Value,
    state: Option<State>,
) -> Event {
    Event {
        version: VERSION,
        installation: "inst-1".into(),
        time: time.into(),
        corr: Some(corr.into()),
        kind,
        component: Some("gateway".into()),
        target: target.map(str::to_string),
        action: Some(action.into()),
        inputs: json!({}),
        outputs,
        state,
    }
}

/// A `run` line on these servers, each with this profile. A run of `retest` has none.
pub fn run(time: &str, action: &str, corr: &str, phase: &str, profile: &str, on: &[&str]) -> Event {
    let each = |value: &dyn Fn(&str) -> Value| -> Value {
        let map: Map<String, Value> = on.iter().map(|s| (s.to_string(), value(s))).collect();
        Value::Object(map)
    };
    let mut outputs = json!({ "phase": phase, "targets": on });
    if action == "check" {
        outputs["profiles"] = each(&|_| json!(profile));
    }
    if phase == "started" {
        outputs["hosts"] = each(&identity);
    }
    event(time, Kind::Run, action, corr, None, outputs, None)
}

/// The line of one check: `clean`, `finding`, `check_failed` or `not_checked`.
pub fn result(
    time: &str,
    action: &str,
    corr: &str,
    server: &str,
    check: &str,
    state: &str,
) -> Event {
    let items = if state == "finding" {
        json!([{ "key": "a", "fields": ["read-value"] }])
    } else {
        json!([])
    };
    let reason = match state {
        "check_failed" => json!("read_failed"),
        "not_checked" => json!("helper_too_old"),
        _ => Value::Null,
    };
    let outputs = json!({
        "check": check,
        "items": items,
        "reason": reason,
        "results": [{ "fact": "sshd_config", "argument": null, "value": "read-value" }],
    });
    let state = State::from_name(state);
    event(
        time,
        Kind::Check,
        action,
        corr,
        Some(server),
        outputs,
        state,
    )
}

/// A gate line (`refused` or `check_failed`) or a target line (`not_checked`).
pub fn whole(
    time: &str,
    action: &str,
    corr: &str,
    server: &str,
    state: &str,
    reason: &str,
) -> Event {
    let mut outputs = json!({ "reason": reason });
    if state == "not_checked" {
        outputs["check"] = Value::Null;
    }
    let (kind, state) = match state {
        "refused" => (Kind::Refusal, None),
        state => (Kind::Check, State::from_name(state)),
    };
    event(time, kind, action, corr, Some(server), outputs, state)
}

/// A complete run of `check` on one server with the profile `strict`.
pub fn complete(time: &str, corr: &str, server: &str, checks: &[(&str, &str)]) -> Vec<Event> {
    let mut events = vec![run(time, "check", corr, "started", "strict", &[server])];
    for (check, state) in checks {
        events.push(result(time, "check", corr, server, check, state));
    }
    events.push(run(time, "check", corr, "complete", "strict", &[server]));
    events
}

/// The `outputs` that hold a plan of the check `LOGIN`.
pub fn plan(id: &str) -> Value {
    json!({
        "plan_id": id,
        "check": LOGIN,
        "expires": "2026-12-20T13:00:00Z",
        "guard_delay": 120,
    })
}

/// The line that starts a plan.
pub fn planned(time: &str, id: &str, server: &str) -> Event {
    let outputs = json!({ "check": LOGIN, "reason": null, "plan": plan(id) });
    let state = Some(State::Finding);
    event(
        time,
        Kind::Check,
        "fix_plan",
        id,
        Some(server),
        outputs,
        state,
    )
}

/// Writes the events and returns the `seq` of the last line.
pub fn append(writer: &mut Writer, events: &[Event]) -> u64 {
    for event in events {
        writer.append(event).unwrap();
    }
    writer.seq()
}

/// The fold of one pass over the whole record.
pub fn one_pass(dir: &Path) -> Fold {
    let mut fold = Fold::default();
    evidence::read_chain(dir, |line| fold.line(&line)).unwrap();
    fold
}
