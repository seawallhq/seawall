//! The daily run of the domains: `domain_daily` checks the proof of every domain of the scope file.
//!
//! One run goes at a time, and one more can wait behind it. The table is apart from the runs of
//! `check` and `retest`, so neither blocks the other. A run writes its `intent` line before it enters
//! the table, a `proof` or a `refusal` line for each domain, and one `outcome` line at its end. All
//! have the run id as `corr`. A run that a restart cut off gets its `outcome` from `recover.rs`.
//!
//! The lock of the table is held for every change of it, with the record line that belongs to the
//! change, and never during a lookup. The locks are taken in this order: the control lock, the table,
//! the state of the domains, the record.
//!
//! See docs/designs/domain_assessment.md, "Runs", "Gateway operations" and "Record".

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use domain::data::{ROOT_HINTS, ROOT_HINTS_NAME, data_sha256};
use domain::lookup::DnsProof;
use domain::reasons::Reason;
use domain::runs::new_run_id;
use evidence::{Kind, State};
use gateway::scope;
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::domain_flow::{NoProof, Refused, ask_end_run, ask_now, ask_proof, runtime};
use crate::{Caller, Entry, Gateway, record_failed, request_inputs};

/// The `action` of the `intent` and the `outcome` line of a run.
pub(crate) const RUN: &str = "run";
/// The operation, and the `action` of its `refusal` lines.
pub(crate) const DOMAIN_DAILY: &str = "domain_daily";
/// The time that a run has for each domain, and the time added once, in seconds.
const DOMAIN_SECONDS: usize = 1800;
const EXTRA_SECONDS: usize = 60;
/// How long a run that ended waits for the service to take note of it.
const END_RUN_TIME: Duration = Duration::from_secs(5);

/// What the thread of a run does, on the runtime of the run.
type Work = Box<dyn FnOnce(Runtime) + Send>;
/// Starts a run: builds its runtime and spawns its thread. After an error nothing runs, and the work
/// is dropped.
type Start = Box<dyn Fn(Work) -> io::Result<()> + Send + Sync>;

/// The running place and the waiting place of the domain runs.
pub(crate) struct RunTable {
    places: Mutex<Places>,
    start: Start,
}

/// A run waits only behind a running one.
#[derive(Default)]
struct Places {
    running: Option<Arc<DailyRun>>,
    waiting: Option<Arc<DailyRun>>,
}

impl Default for RunTable {
    fn default() -> Self {
        RunTable::with_start(Box::new(|work| {
            let runtime = runtime()?;
            thread::Builder::new()
                .spawn(move || work(runtime))
                .map(drop)
        }))
    }
}

impl RunTable {
    fn with_start(start: Start) -> Self {
        RunTable {
            places: Mutex::default(),
            start,
        }
    }

    /// A poisoned lock keeps its value: each change of a place is one assignment.
    fn lock(&self) -> MutexGuard<'_, Places> {
        self.places.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Marks the running and the waiting run as stopped. A later `resume` does not clear the mark.
    pub(crate) fn stop(&self) {
        let places = self.lock();
        for run in places.running.iter().chain(&places.waiting) {
            // It keeps the value also when the run does not look yet.
            run.stop.send_replace(true);
        }
    }
}

/// One daily run.
struct DailyRun {
    /// The `corr` of its lines.
    id: String,
    /// Who asked for the run, for its `refusal` lines.
    caller: Caller,
    request: Value,
    /// The domains of the scope file at the request, in file order.
    domains: Vec<String>,
    /// Set by a `stop`.
    stop: watch::Sender<bool>,
}

/// Gives the running place back when the thread of a run ends, also by a panic, so the waiting run
/// starts.
struct RunPlace<'a> {
    gateway: &'a Arc<Gateway>,
    id: &'a str,
}

impl Drop for RunPlace<'_> {
    fn drop(&mut self) {
        self.gateway.leave(self.id, None);
    }
}

/// The `outputs` of the `outcome` line of a run. `domains` holds the domains that got their `proof`
/// or `refusal` line in the run. A run of proof checks has no probe session.
pub(crate) fn outcome_outputs(state: State, domains: &[String]) -> Value {
    let reason = (state == State::Stopped).then_some(Reason::Stopped.as_str());
    json!({ "sessions": 0, "sessions_done": 0, "reason": reason, "domains": domains })
}

/// Checks the domains one after the other. It gives the state of the run and the domains whose line
/// is written. A stop drops the open lookup, whose domain then gets no line. A write that fails, or a
/// state that cannot be read from the record, ends the run with no further lookup.
async fn check_domains<'a, F>(
    domains: &'a [String],
    mut stop: watch::Receiver<bool>,
    ask: impl Fn(&'a str) -> F,
    mut write: impl FnMut(&'a str, Result<DnsProof, NoProof>) -> bool,
) -> (State, Vec<String>)
where
    F: Future<Output = Result<DnsProof, NoProof>>,
{
    let mut written = Vec::new();
    for domain in domains {
        let result = tokio::select! {
            // A stop comes first, so a stopped run sends nothing more.
            biased;
            Ok(_) = stop.wait_for(|stopped| *stopped) => return (State::Stopped, written),
            result = ask(domain) => result,
        };
        if !write(domain, result) {
            return (State::Failed, written);
        }
        written.push(domain.clone());
    }
    (State::Completed, written)
}

impl Gateway {
    /// Runs `domain_daily`: starts a run over every domain of the scope file, or lets it wait behind
    /// the run that is going, and answers at once. The refusals come in this order: `stopped`,
    /// `chain_queued`, `scope_file_invalid`, `no_domain`, `lookup_unavailable` and
    /// `lookup_bad_output`.
    pub(crate) fn domain_daily(self: &Arc<Self>, caller: &Caller, request: &Value) -> Value {
        match self.new_daily_run(caller, request) {
            Ok(run) => self.enter(run),
            Err(refused) => self.refuse_daily(caller, request, refused),
        }
    }

    fn refuse_daily(&self, caller: &Caller, request: &Value, refused: Refused) -> Value {
        let reason = refused.reason.as_str();
        self.refuse_domain(caller, DOMAIN_DAILY, request, None, reason, refused.detail)
    }

    /// The run of a request, after the refusals. The last one asks the service for the end of the new
    /// run, which changes nothing there and causes no DNS query, so it shows whether the service
    /// answers.
    fn new_daily_run(&self, caller: &Caller, request: &Value) -> Result<DailyRun, Refused> {
        self.has_place(&self.domain_runs.lock())?;
        let scope = scope::load(&self.config.scope).map_err(|detail| Refused {
            reason: Reason::ScopeFileInvalid,
            detail: Some(detail),
        })?;
        if scope.domains.is_empty() {
            return Err(Reason::NoDomain.into());
        }
        let id = new_run_id();
        ask_now(runtime, ask_end_run(&self.lookup, &id))?;
        Ok(DailyRun {
            id,
            caller: caller.clone(),
            request: request.clone(),
            domains: scope.domains.into_iter().map(|d| d.name).collect(),
            stop: watch::Sender::new(false),
        })
    }

    /// Whether a new run can start or wait now.
    fn has_place(&self, places: &Places) -> Result<(), Refused> {
        if self.plans.stopped() {
            Err(Reason::Stopped.into())
        } else if places.waiting.is_some() {
            Err(Reason::ChainQueued.into())
        } else {
            Ok(())
        }
    }

    /// Writes the `intent` line of a run and gives it a place. A stop or another request can have
    /// come since the first test, so the test runs again with the lock held. A stop that comes later
    /// waits for the lock and then marks the run.
    fn enter(self: &Arc<Self>, run: DailyRun) -> Value {
        let mut places = self.domain_runs.lock();
        if let Err(refused) = self.has_place(&places) {
            return self.refuse_daily(&run.caller, &run.request, refused);
        }
        let queued_after = places.running.as_ref().map(|running| running.id.clone());
        let queued = queued_after.is_some();
        let wait_seconds = run.domains.len() * DOMAIN_SECONDS + EXTRA_SECONDS;
        let mut inputs = json!({
            "phase": "passive",
            "trigger": "daily",
            "queued_after": queued_after,
            "domains": run.domains,
            "scope_domains": run.domains,
            "provider_list_date": null,
            "data_sha256": data_sha256(&[(ROOT_HINTS_NAME, ROOT_HINTS.as_bytes())]),
            "allowlist_sha256": null,
            "hello": null,
            "nuclei_isolation": null,
        });
        if cfg!(feature = "test-ranges") {
            inputs["test_ranges"] = json!(true);
        }
        let entry = Entry {
            kind: Kind::Intent,
            target: None,
            outputs: json!({ "sessions": [], "hosts": [], "wait_seconds": wait_seconds }),
            state: None,
        };
        let Some(fingerprint) = self.write_run_line(&run.id, RUN, inputs, entry) else {
            return record_failed();
        };
        let answer = json!({
            "ok": true,
            "run": run.id,
            "queued": queued,
            "wait_seconds": wait_seconds,
            "fingerprint": fingerprint,
        });
        if queued {
            places.waiting = Some(Arc::new(run));
        } else {
            self.begin(&mut places, Arc::new(run));
        }
        answer
    }

    /// Puts a run in the running place and starts it. A run that cannot start gets its `outcome`
    /// `failed` and leaves the place before the lock ends, so no request waits behind a run that no
    /// thread drives.
    fn begin(self: &Arc<Self>, places: &mut Places, run: Arc<DailyRun>) {
        places.running = Some(Arc::clone(&run));
        let (gateway, own) = (Arc::clone(self), Arc::clone(&run));
        // The work holds no `RunPlace`: a start that fails drops the work on this thread, which
        // holds the lock that the `RunPlace` asks for.
        let work: Work = Box::new(move |runtime| gateway.drive(&own, &runtime));
        if let Err(e) = (self.domain_runs.start)(work) {
            eprintln!("seawall-gatewayd: starting the run {}: {e}", run.id);
            places.running = None;
            self.write_outcome(&run.id, State::Failed, &[]);
        }
    }

    /// Does the work of a run, on the thread of the run.
    fn drive(self: &Arc<Self>, run: &DailyRun, runtime: &Runtime) {
        let _place = RunPlace {
            gateway: self,
            id: &run.id,
        };
        let ask = |domain| async move {
            let token = self.token(domain)?;
            Ok(ask_proof(&self.lookup, Some(&run.id), domain, token).await?)
        };
        let write = |domain: &str, result: Result<DnsProof, NoProof>| match result {
            Ok(proof) => self.write_check(&run.id, domain, &proof),
            Err(NoProof::Refused(refused)) => self.write_refused(run, domain, &refused),
            Err(NoProof::Record) => false,
        };
        let checks = check_domains(&run.domains, run.stop.subscribe(), ask, write);
        let (state, domains) = runtime.block_on(checks);
        self.leave(&run.id, Some((state, &domains)));
        // After a stop nothing more goes to the service. The place is free, and a run whose end the
        // service never hears of blocks nothing, so the result does not matter.
        if state != State::Stopped {
            let end = async { timeout(END_RUN_TIME, ask_end_run(&self.lookup, &run.id)).await };
            let _ = runtime.block_on(end);
        }
    }

    /// Writes the `refusal` line of one domain of a run, and says whether the write worked.
    fn write_refused(&self, run: &DailyRun, domain: &str, refused: &Refused) -> bool {
        let entry = Entry {
            kind: Kind::Refusal,
            target: Some(domain.to_owned()),
            outputs: refused.outputs(),
            state: None,
        };
        let inputs = request_inputs(&run.caller, &run.request);
        self.write_run_line(&run.id, DOMAIN_DAILY, inputs, entry)
            .is_some()
    }

    /// Writes the `outcome` line of a run, and says whether the write worked.
    fn write_outcome(&self, id: &str, state: State, domains: &[String]) -> bool {
        let entry = Entry {
            kind: Kind::Outcome,
            target: None,
            outputs: outcome_outputs(state, domains),
            state: Some(state),
        };
        self.write_run_line(id, RUN, json!({}), entry).is_some()
    }

    /// Ends a run: writes its `outcome` line, frees its place and starts the waiting run. When the
    /// line cannot be written, it tries `failed` once. When that fails too, the record takes no line,
    /// so the waiting run does not start. Without `ended`, the thread of the run panicked, and the
    /// next start of the gateway writes the line. A run that has no running place any more changes
    /// nothing.
    fn leave(self: &Arc<Self>, id: &str, ended: Option<(State, &[String])>) {
        let mut places = self.domain_runs.lock();
        if places.running.as_ref().is_none_or(|run| run.id != id) {
            return;
        }
        let written = ended.is_none_or(|(state, domains)| {
            self.write_outcome(id, state, domains)
                || (state != State::Failed && self.write_outcome(id, State::Failed, domains))
        });
        places.running = None;
        let Some(next) = places.waiting.take() else {
            return;
        };
        if *next.stop.borrow() {
            self.write_outcome(&next.id, State::Stopped, &[]);
        } else if written {
            self.begin(&mut places, next);
        } else {
            self.write_outcome(&next.id, State::Failed, &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::tests::test_gateway;

    /// A start that keeps the work of each run and runs nothing. While `fails` is set, it drops the
    /// work and gives an error, as a spawn that fails does.
    #[derive(Clone, Default)]
    struct FakeStart {
        fails: Arc<AtomicBool>,
        started: Arc<Mutex<Vec<Work>>>,
    }

    impl FakeStart {
        fn table(&self) -> RunTable {
            let start = self.clone();
            RunTable::with_start(Box::new(move |work| {
                if start.fails.load(Ordering::SeqCst) {
                    drop(work);
                    return Err(io::Error::other("no more threads"));
                }
                start.started.lock().unwrap().push(work);
                Ok(())
            }))
        }

        fn count(&self) -> usize {
            self.started.lock().unwrap().len()
        }

        /// Does the work of the run that started first.
        fn work(&self) {
            let work = self.started.lock().unwrap().remove(0);
            work(runtime().unwrap());
        }
    }

    /// A gateway with a fake start, its folder and that start. No lookup service answers, and no
    /// domain has a token.
    fn gateway(name: &str) -> (Arc<Gateway>, PathBuf, FakeStart) {
        let (mut gateway, dir) = test_gateway(name);
        let start = FakeStart::default();
        Arc::get_mut(&mut gateway).unwrap().domain_runs = start.table();
        (gateway, dir, start)
    }

    fn run(id: &str) -> DailyRun {
        DailyRun {
            id: id.into(),
            caller: Caller {
                uid: 0,
                user: None,
                role: None,
            },
            request: json!({ "op": DOMAIN_DAILY }),
            domains: vec!["a.example".into(), "b.example".into()],
            stop: watch::Sender::new(false),
        }
    }

    /// The ids of the running and the waiting run.
    fn places(gateway: &Gateway) -> (Option<String>, Option<String>) {
        let places = gateway.domain_runs.lock();
        let id = |place: &Option<Arc<DailyRun>>| place.as_ref().map(|run| run.id.clone());
        (id(&places.running), id(&places.waiting))
    }

    /// The kind, the `corr`, the state and the `domains` or the target of each line of the record.
    fn lines(gateway: &Gateway) -> Vec<String> {
        let lines = evidence::read_all(&gateway.config.record).unwrap();
        let text = |line: &Value| {
            let about = match line["kind"].as_str() {
                Some("outcome") => &line["outputs"]["domains"],
                _ => &line["target"],
            };
            let word = |value: &Value| value.as_str().unwrap_or("-").to_owned();
            let (kind, corr, state) = (&line["kind"], &line["corr"], &line["state"]);
            format!("{} {} {} {about}", word(kind), word(corr), word(state))
        };
        lines.iter().map(text).collect()
    }

    fn proof(domain: &str) -> DnsProof {
        DnsProof {
            domain: domain.into(),
            error: None,
            servers: Vec::new(),
            cname: None,
        }
    }

    #[test]
    fn a_write_that_fails_ends_the_run_with_no_further_lookup() {
        let domains = run("r1").domains;
        for (fails_at, state, asked, written) in [
            (0, State::Failed, 1, 0),
            (1, State::Failed, 2, 1),
            (2, State::Completed, 2, 2),
        ] {
            let asks = Cell::new(0);
            let mut writes = 0;
            let checks = check_domains(
                &domains,
                watch::Sender::new(false).subscribe(),
                |domain| {
                    asks.set(asks.get() + 1);
                    async move { Ok(proof(domain)) }
                },
                |_, _| {
                    writes += 1;
                    writes <= fails_at
                },
            );
            let ended = runtime().unwrap().block_on(checks);
            assert_eq!(ended, (state, domains[..written].to_vec()));
            assert_eq!(asks.get(), asked);
        }
    }

    /// A stop during the second lookup drops it: its result is not written.
    #[test]
    fn a_stop_drops_the_open_lookup() {
        let run = run("r1");
        let polled = RefCell::new(Vec::new());
        let checks = check_domains(
            &run.domains,
            run.stop.subscribe(),
            |domain| {
                let (stop, polled) = (&run.stop, &polled);
                async move {
                    polled.borrow_mut().push(domain);
                    if domain == "b.example" {
                        stop.send_replace(true);
                        tokio::task::yield_now().await;
                        std::future::pending::<()>().await;
                    }
                    Err(Reason::NoToken.into())
                }
            },
            |_, _| true,
        );
        let ended = runtime().unwrap().block_on(checks);
        assert_eq!(ended, (State::Stopped, vec!["a.example".to_owned()]));
        assert_eq!(*polled.borrow(), ["a.example", "b.example"]);

        // A run that is marked before it starts asks nothing.
        let checks = check_domains(
            &run.domains,
            run.stop.subscribe(),
            |_| async { panic!("a lookup after the stop") },
            |_, _| true,
        );
        let ended = runtime().unwrap().block_on(checks);
        assert_eq!(ended, (State::Stopped, Vec::new()));
    }

    #[test]
    fn a_run_waits_for_the_one_ahead_and_a_third_is_refused() {
        let (gateway, dir, start) = gateway("daily-queue");
        assert_eq!(gateway.enter(run("r1"))["queued"], false);
        assert_eq!(gateway.enter(run("r2"))["queued"], true);
        // Two requests can both pass the first test. The second test refuses one.
        assert_eq!(gateway.enter(run("r3"))["error"], "chain_queued");
        assert_eq!(start.count(), 1);
        start.work();
        assert_eq!(places(&gateway), (Some("r2".into()), None));
        start.work();
        assert_eq!(places(&gateway), (None, None));
        let both = r#"["a.example","b.example"]"#;
        assert_eq!(
            lines(&gateway),
            [
                "intent r1 - null".to_owned(),
                "intent r2 - null".into(),
                "refusal - - null".into(),
                r#"refusal r1 - "a.example""#.into(),
                r#"refusal r1 - "b.example""#.into(),
                format!("outcome r1 completed {both}"),
                r#"refusal r2 - "a.example""#.into(),
                r#"refusal r2 - "b.example""#.into(),
                format!("outcome r2 completed {both}"),
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_stop_after_the_first_test_refuses_the_run() {
        let (gateway, dir, start) = gateway("daily-stop");
        gateway.plans.stop();
        assert_eq!(gateway.enter(run("r1"))["error"], "stopped");
        assert_eq!(start.count(), 0);
        assert_eq!(places(&gateway), (None, None));
        assert_eq!(lines(&gateway), ["refusal - - null"]);
        // The stop state comes before a full table.
        gateway.plans.resume();
        gateway.enter(run("r1"));
        gateway.enter(run("r2"));
        gateway.plans.stop();
        assert_eq!(gateway.enter(run("r3"))["error"], "stopped");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_resume_does_not_clear_the_mark_of_a_run() {
        let (gateway, dir, start) = gateway("daily-resume");
        gateway.enter(run("r1"));
        gateway.enter(run("r2"));
        let caller = run("r1").caller;
        let request = json!({ "op": "stop" });
        gateway.control(&caller, &request, "stop", true);
        gateway.control(&caller, &request, "resume", false);
        start.work();
        // The waiting run ends with no thread of its own.
        assert_eq!(start.count(), 0);
        assert_eq!(places(&gateway), (None, None));
        assert_eq!(
            lines(&gateway)[4..],
            ["outcome r1 stopped []", "outcome r2 stopped []"]
        );
        assert_eq!(gateway.enter(run("r3"))["queued"], false);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_whose_intent_cannot_be_written_gets_no_place() {
        let (gateway, dir, start) = gateway("daily-intent");
        fs::remove_dir_all(&gateway.config.record).unwrap();
        *gateway.lock_record() = None;
        assert_eq!(gateway.enter(run("r1")), record_failed());
        assert_eq!(start.count(), 0);
        assert_eq!(places(&gateway), (None, None));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_run_starts_the_waiting_one_when_its_outcome_is_written() {
        let (gateway, dir, start) = gateway("daily-failed");
        gateway.enter(run("r1"));
        gateway.enter(run("r2"));
        gateway.leave("r1", Some((State::Failed, &["a.example".into()])));
        assert_eq!(places(&gateway), (Some("r2".into()), None));
        assert_eq!(start.count(), 2);
        assert_eq!(lines(&gateway)[2..], [r#"outcome r1 failed ["a.example"]"#]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_record_that_takes_no_line_starts_no_waiting_run() {
        let (gateway, dir, start) = gateway("daily-no-record");
        gateway.enter(run("r1"));
        gateway.enter(run("r2"));
        // The record goes away, so every write fails.
        let (record, saved) = (&gateway.config.record, dir.join("saved"));
        fs::rename(record, &saved).unwrap();
        *gateway.lock_record() = None;
        start.work();
        assert_eq!(start.count(), 0);
        assert_eq!(places(&gateway), (None, None));
        fs::rename(&saved, record).unwrap();
        // Neither run has an outcome, so the next start of the gateway writes both.
        assert_eq!(lines(&gateway), ["intent r1 - null", "intent r2 - null"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_that_panics_starts_the_waiting_one() {
        let (gateway, dir, start) = gateway("daily-panic");
        gateway.enter(run("r1"));
        gateway.enter(run("r2"));
        let own = Arc::clone(&gateway);
        let joined = thread::spawn(move || {
            let _place = RunPlace {
                gateway: &own,
                id: "r1",
            };
            panic!("a run that fails, for the test");
        })
        .join();
        assert!(joined.is_err());
        assert_eq!(places(&gateway), (Some("r2".into()), None));
        assert_eq!(start.count(), 2);
        // The next start of the gateway writes the outcome of the first run.
        assert_eq!(lines(&gateway).len(), 2);
        // A place that the run no longer has is not given back again.
        gateway.leave("r1", None);
        assert_eq!(places(&gateway), (Some("r2".into()), None));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_that_cannot_start_ends_failed() {
        let (gateway, dir, start) = gateway("daily-no-start");
        start.fails.store(true, Ordering::SeqCst);
        let answer = gateway.enter(run("r1"));
        // The answer names the run, and the record says how it ended.
        assert_eq!(
            (&answer["ok"], &answer["run"]),
            (&json!(true), &json!("r1"))
        );
        assert_eq!(places(&gateway), (None, None));
        assert_eq!(
            lines(&gateway),
            ["intent r1 - null", "outcome r1 failed []"]
        );
        start.fails.store(false, Ordering::SeqCst);
        assert_eq!(gateway.enter(run("r2"))["queued"], false);
        assert_eq!(start.count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_waiting_run_that_cannot_start_frees_the_place() {
        let (gateway, dir, start) = gateway("daily-no-next");
        gateway.enter(run("r1"));
        gateway.enter(run("r2"));
        start.fails.store(true, Ordering::SeqCst);
        start.work();
        assert_eq!(places(&gateway), (None, None));
        assert_eq!(
            lines(&gateway)[4..],
            [
                r#"outcome r1 completed ["a.example","b.example"]"#,
                "outcome r2 failed []"
            ]
        );
        start.fails.store(false, Ordering::SeqCst);
        assert_eq!(gateway.enter(run("r3"))["queued"], false);
        assert_eq!(start.count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_reason_of_an_outcome_is_that_of_a_stop() {
        for (state, reason) in [
            (State::Completed, Value::Null),
            (State::Failed, Value::Null),
            (State::Unknown, Value::Null),
            (State::Stopped, json!("stopped")),
        ] {
            assert_eq!(
                outcome_outputs(state, &["a.example".into()]),
                json!({"sessions": 0, "sessions_done": 0, "reason": reason, "domains": ["a.example"]})
            );
        }
    }
}
