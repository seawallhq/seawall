//! The runs of domains: `domain_daily` checks the proof of every domain of the scope file, and
//! `discover` checks the proof of one domain, then its mail and DNS settings (`passive.rs`), and then
//! searches for its hosts (`discovery.rs`).
//!
//! One run goes at a time. A daily run can wait behind it, and a `discover` never waits. The table is
//! apart from the runs of `check` and `retest`, so neither blocks the other. A run writes its
//! `intent` line before it enters the table, a `proof` or a `refusal` line for each domain, and one
//! `outcome` line at its end. A `discover` also writes a `check` line for each check, and a `discovery`
//! line for each host that is new, changed or gone. All have the run id as `corr`. A run that a restart cut off gets its `outcome` from `recover.rs`.
//!
//! A `discover` asks the lookup service for nothing before its answer went out. The thread that serves
//! the connection says so with [`RunTable::answered`].
//!
//! The lock of the table is held for every change of it, with the record line that belongs to the
//! change, and never during a lookup. The locks are taken in this order: the control lock, the table,
//! the state of the domains, the record.
//!
//! See docs/designs/domain_assessment.md, "Runs", "Gateway operations" and "Record".

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::slice;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use domain::data::{ROOT_HINTS, ROOT_HINTS_NAME, data_sha256};
use domain::hosts::{DISCOVER as DISCOVERY, Hosts, OUTSIDE_CHECK};
use domain::lookup::{Certificates, DnsProof, RecordType};
use domain::mail::Reply;
use domain::net::ipnet::IpNet;
use domain::reasons::Reason;
use domain::runs::new_run_id;
use evidence::{Kind, State};
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use crate::discovery::{Ask, HostLine, Summary, Written};
use crate::domain_flow::{
    NoProof, ProofLine, Refused, ask_agreed, ask_ct, ask_end_run, ask_now, ask_proof, ask_rdap,
    ask_resolve, runtime, state_of,
};
use crate::passive::{CheckLine, outcome_entry};
use crate::recover::OpenRun;
use crate::{Caller, Entry, Gateway, WRITE_TIMEOUT, log, record_failed, request_inputs};

/// The `action` of the `intent` and the `outcome` line of a run.
pub(crate) const RUN: &str = "run";
/// The operation, and the `action` of its `refusal` lines.
pub(crate) const DOMAIN_DAILY: &str = "domain_daily";
/// The operation, and the `action` of its `refusal` lines.
pub(crate) const DISCOVER: &str = "discover";
/// The `action` of the `proof` lines of a daily run.
pub(crate) const DAILY: &str = "daily";
/// The `action` of the `proof` line of a `discover`.
pub(crate) const BEFORE_RUN: &str = "before_run";
/// The time that a run has for the questions about each domain, and the time added once, in seconds.
const DOMAIN_SECONDS: u32 = 1800;
const EXTRA_SECONDS: u32 = 60;
/// The time after that in which a `discover` can still write the lines of the hosts, in seconds. Each
/// line waits for the disk, and 10,000 new hosts can need 20,000 lines.
const WRITE_SECONDS: u32 = 240;
/// How long a `discover` waits until its answer went out: twice the longest time of that write.
const ANSWERED_TIME: Duration = WRITE_TIMEOUT.saturating_mul(2);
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
    running: Option<Arc<DomainRun>>,
    waiting: Option<Arc<DomainRun>>,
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

    /// Lets the `discover` with this id start its work, because the write of its answer came back. A
    /// caller that is gone does not end a run, so a write that failed counts too.
    pub(crate) fn answered(&self, id: &str) {
        let running = self.lock().running.clone();
        if let Some(run) = running.filter(|run| run.id == id)
            && let Job::Discover { answered, .. } = &run.job
        {
            answered.send_replace(true);
        }
    }
}

/// What a run does.
enum Job {
    /// The proof check of every domain of the scope file.
    Daily,
    /// The proof check of one domain, its passive checks and the search for its hosts.
    Discover {
        domain: String,
        /// The declared ranges of the domain in the scope file.
        ranges: Vec<IpNet>,
        /// The DKIM selectors of the domain in the scope file.
        selectors: Vec<String>,
        /// Set when the write of the answer came back.
        answered: watch::Sender<bool>,
    },
}

/// One run of domains.
struct DomainRun {
    /// The `corr` of its lines.
    id: String,
    /// Who asked for the run, for its `refusal` lines.
    caller: Caller,
    request: Value,
    /// The domains of the scope file at the request, in file order.
    domains: Vec<String>,
    job: Job,
    /// Set by a `stop`.
    stop: watch::Sender<bool>,
}

impl DomainRun {
    fn new(caller: &Caller, request: &Value, domains: Vec<String>, job: Job) -> Self {
        DomainRun {
            id: new_run_id(),
            caller: caller.clone(),
            request: request.clone(),
            domains,
            job,
            stop: watch::Sender::new(false),
        }
    }

    /// The operation that asked for the run.
    fn operation(&self) -> &'static str {
        match self.job {
            Job::Daily => DOMAIN_DAILY,
            Job::Discover { .. } => DISCOVER,
        }
    }

    /// The domains that the run is about.
    fn own_domains(&self) -> &[String] {
        match &self.job {
            Job::Daily => &self.domains,
            Job::Discover { domain, .. } => slice::from_ref(domain),
        }
    }

    /// The `target` of the `intent` and the `outcome` line.
    fn target(&self) -> Option<String> {
        match &self.job {
            Job::Daily => None,
            Job::Discover { domain, .. } => Some(domain.clone()),
        }
    }

    /// The result of the work, or `None` when a stop ends the run first. A stop comes before a result
    /// that is ready, so a stopped run sends nothing more. It drops the work with its open lookups.
    async fn unless_stopped<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        let mut stop = self.stop.subscribe();
        tokio::select! {
            biased;
            Ok(_) = stop.wait_for(|stopped| *stopped) => None,
            result = work => Some(result),
        }
    }
}

/// The state of a run that ended, and the `domains` of its `outcome` line.
type Ended = (State, Vec<Value>);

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

/// The `outputs` of the `outcome` line of a run. `domains` holds an entry for each domain that got its
/// `proof` or `refusal` line in the run: the name in a daily run, and [`outcome_entry`] in a
/// `discover`. Neither run has a probe session.
fn outcome_outputs(state: State, domains: &[Value]) -> Value {
    let reason = (state == State::Stopped).then_some(Reason::Stopped.as_str());
    json!({ "sessions": 0, "sessions_done": 0, "reason": reason, "domains": domains })
}

/// The `outputs` of the `outcome` line that ends a run which a restart cut off. Only a `discover` has
/// a target.
pub(crate) fn unknown_outputs(run: &OpenRun) -> Value {
    let entry = |domain: &String| match run.target {
        Some(_) => outcome_entry(domain, false, None),
        None => json!(domain),
    };
    let domains: Vec<Value> = run.domains.iter().map(entry).collect();
    outcome_outputs(State::Unknown, &domains)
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

/// The questions of the search for hosts, through the lookup service.
struct Lookups<'a> {
    gateway: &'a Gateway,
    run: &'a str,
    domain: &'a str,
}

impl Ask for Lookups<'_> {
    async fn resolve(&self, name: String, record: RecordType) -> Reply {
        ask_resolve(&self.gateway.lookup, self.run, name, record).await
    }

    async fn certificates(&self) -> Result<Certificates, Reason> {
        ask_ct(&self.gateway.lookup, self.run, self.domain).await
    }

    async fn owner(&self, address: IpAddr) -> Result<Option<String>, String> {
        ask_rdap(&self.gateway.lookup, self.run, address).await
    }
}

impl Gateway {
    /// Runs `domain_daily`: starts a run over every domain of the scope file, or lets it wait behind
    /// the run that is going, and answers at once. The refusals come in this order: `stopped`,
    /// `chain_queued`, `scope_file_invalid`, `no_domain`, `lookup_unavailable` and
    /// `lookup_bad_output`.
    pub(crate) fn domain_daily(self: &Arc<Self>, caller: &Caller, request: &Value) -> Value {
        match self.new_daily_run(caller, request) {
            Ok(run) => self.enter(run),
            Err(refused) => {
                let reason = refused.reason.as_str();
                self.refuse_domain(caller, DOMAIN_DAILY, request, None, reason, refused.detail)
            }
        }
    }

    /// Runs `discover`: starts a passive run of one domain and answers at once. The refusals come in
    /// this order: `stopped`, `run_in_progress`, `scope_file_invalid`, `not_in_scope`, `no_token`,
    /// `lookup_unavailable`, `lookup_bad_output` and `proof_lapsed`.
    pub(crate) fn discover(
        self: &Arc<Self>,
        caller: &Caller,
        request: &Value,
        domain: &str,
    ) -> Value {
        match self.new_discover(caller, request, domain) {
            Ok(run) => self.enter(run),
            Err(NoProof::Record) => record_failed(),
            Err(NoProof::Refused(refused)) => {
                let (reason, detail) = (refused.reason.as_str(), refused.detail);
                self.refuse_domain(caller, DISCOVER, request, Some(domain), reason, detail)
            }
        }
    }

    /// The run of a `discover`, after the refusals. It asks the service for the end of the new run, as
    /// [`Gateway::new_daily_run`] does.
    fn new_discover(
        &self,
        caller: &Caller,
        request: &Value,
        domain: &str,
    ) -> Result<DomainRun, NoProof> {
        self.has_place(&self.domain_runs.lock(), DISCOVER)?;
        let scope = self.scope_domains()?;
        let entry = scope.iter().find(|entry| entry.name == domain);
        let entry = entry.ok_or(Reason::NotInScope)?;
        let job = Job::Discover {
            domain: domain.to_owned(),
            ranges: entry.ranges.clone(),
            selectors: entry.dkim_selectors.clone(),
            answered: watch::Sender::new(false),
        };
        self.token(domain)?;
        let domains = scope.into_iter().map(|entry| entry.name).collect();
        let run = DomainRun::new(caller, request, domains, job);
        ask_now(runtime, ask_end_run(&self.lookup, &run.id))?;
        if self.lapsed(domain)? {
            return Err(Reason::ProofLapsed.into());
        }
        Ok(run)
    }

    /// The run of a request, after the refusals. The last one asks the service for the end of the new
    /// run, which changes nothing there and causes no DNS query, so it shows whether the service
    /// answers.
    fn new_daily_run(&self, caller: &Caller, request: &Value) -> Result<DomainRun, Refused> {
        self.has_place(&self.domain_runs.lock(), DOMAIN_DAILY)?;
        let scope = self.scope_domains()?;
        if scope.is_empty() {
            return Err(Reason::NoDomain.into());
        }
        let domains = scope.into_iter().map(|entry| entry.name).collect();
        let run = DomainRun::new(caller, request, domains, Job::Daily);
        ask_now(runtime, ask_end_run(&self.lookup, &run.id))?;
        Ok(run)
    }

    /// Whether a new run of this operation can start now, or wait when it is a daily one.
    fn has_place(&self, places: &Places, operation: &str) -> Result<(), Refused> {
        if self.plans.stopped() {
            Err(Reason::Stopped.into())
        } else if operation == DISCOVER && places.running.is_some() {
            Err(Reason::RunInProgress.into())
        } else if places.waiting.is_some() {
            Err(Reason::ChainQueued.into())
        } else {
            Ok(())
        }
    }

    /// Writes the `intent` line of a run and gives it a place. A stop or another request can have
    /// come since the first test, so the test runs again with the lock held. A stop that comes later
    /// waits for the lock and then marks the run.
    fn enter(self: &Arc<Self>, run: DomainRun) -> Value {
        let mut places = self.domain_runs.lock();
        let (operation, target) = (run.operation(), run.target());
        if let Err(refused) = self.has_place(&places, operation) {
            let (target, reason) = (target.as_deref(), refused.reason.as_str());
            let (caller, request) = (&run.caller, &run.request);
            return self.refuse_domain(caller, operation, request, target, reason, refused.detail);
        }
        let queued_after = places.running.as_ref().map(|running| running.id.clone());
        let queued = queued_after.is_some();
        let domains = run.own_domains();
        let writes = match run.job {
            Job::Daily => 0,
            Job::Discover { .. } => WRITE_SECONDS,
        };
        let wait_seconds =
            domains.len() * DOMAIN_SECONDS as usize + (writes + EXTRA_SECONDS) as usize;
        let (trigger, data, provider_date) = match run.job {
            Job::Daily => (
                DAILY,
                &data_sha256(&[(ROOT_HINTS_NAME, ROOT_HINTS.as_bytes())]),
                None,
            ),
            Job::Discover { .. } => (
                "manual",
                &self.outside.data_sha256,
                Some(self.outside.finder.provider_date),
            ),
        };
        let mut inputs = json!({
            "phase": "passive",
            "trigger": trigger,
            "queued_after": queued_after,
            "domains": domains,
            "scope_domains": run.domains,
            "provider_list_date": provider_date,
            "data_sha256": data,
            "allowlist_sha256": null,
            "hello": null,
            "nuclei_isolation": null,
        });
        if cfg!(feature = "test-ranges") {
            inputs["test_ranges"] = json!(true);
        }
        let entry = Entry {
            kind: Kind::Intent,
            target,
            outputs: json!({ "sessions": [], "hosts": [], "wait_seconds": wait_seconds }),
            state: None,
        };
        let Some(fingerprint) = self.write_run_line(&run.id, RUN, inputs, entry) else {
            return record_failed();
        };
        let mut answer = json!({
            "ok": true,
            "run": run.id,
            "wait_seconds": wait_seconds,
            "fingerprint": fingerprint,
        });
        if operation == DOMAIN_DAILY {
            answer["queued"] = json!(queued);
        }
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
    fn begin(self: &Arc<Self>, places: &mut Places, run: Arc<DomainRun>) {
        places.running = Some(Arc::clone(&run));
        let (gateway, own) = (Arc::clone(self), Arc::clone(&run));
        // The work holds no `RunPlace`: a start that fails drops the work on this thread, which
        // holds the lock that the `RunPlace` asks for.
        let work: Work = Box::new(move |runtime| gateway.drive(&own, &runtime));
        if let Err(e) = (self.domain_runs.start)(work) {
            log::error(format_args!("starting the run {}: {e}", run.id));
            places.running = None;
            self.write_outcome(&run, State::Failed, &[]);
        }
    }

    /// Does the work of a run, on the thread of the run.
    fn drive(self: &Arc<Self>, run: &DomainRun, runtime: &Runtime) {
        let _place = RunPlace {
            gateway: self,
            id: &run.id,
        };
        let (state, domains) = match &run.job {
            Job::Daily => runtime.block_on(self.check_proofs(run)),
            Job::Discover {
                domain,
                ranges,
                selectors,
                answered,
            } => {
                let work = self.check_settings_of(run, domain, ranges, selectors, answered);
                runtime.block_on(work)
            }
        };
        self.leave(&run.id, Some((state, &domains)));
        // After a stop nothing more goes to the service. The place is free, and a run whose end the
        // service never hears of blocks nothing, so the result does not matter.
        if state != State::Stopped {
            let end = async { timeout(END_RUN_TIME, ask_end_run(&self.lookup, &run.id)).await };
            let _ = runtime.block_on(end);
        }
    }

    /// Asks for the proof of a domain in a run.
    async fn ask_proof_in(&self, run: &DomainRun, domain: &str) -> Result<DnsProof, NoProof> {
        let token = self.token(domain)?;
        Ok(ask_proof(&self.lookup, Some(&run.id), domain, token).await?)
    }

    /// The work of a daily run.
    async fn check_proofs(&self, run: &DomainRun) -> Ended {
        let ask = |domain| self.ask_proof_in(run, domain);
        let write = |domain: &str, result: Result<DnsProof, NoProof>| match result {
            Ok(proof) => self.write_run_proof(run, domain, &proof).is_some(),
            Err(NoProof::Refused(refused)) => self.write_refused(run, domain, &refused),
            Err(NoProof::Record) => false,
        };
        let checks = check_domains(&run.domains, run.stop.subscribe(), ask, write);
        let (state, domains) = checks.await;
        (state, domains.into_iter().map(Value::from).collect())
    }

    /// The work of a `discover`: the proof check, and for a proved domain its passive checks and the
    /// search for its hosts. The time of the domain begins when the answer went out. A stop before the
    /// search gives each check a line that says so, because none has a line before the last answer is
    /// there.
    async fn check_settings_of(
        &self,
        run: &DomainRun,
        domain: &str,
        ranges: &[IpNet],
        selectors: &[String],
        answered: &watch::Sender<bool>,
    ) -> Ended {
        let stopped = |domains| {
            let written = self.write_checks(run, domain, self.outside.stopped());
            (
                if written {
                    State::Stopped
                } else {
                    State::Failed
                },
                domains,
            )
        };
        let mut answered = answered.subscribe();
        let sent = timeout(ANSWERED_TIME, answered.wait_for(|answered| *answered));
        match run.unless_stopped(sent).await {
            None => return stopped(Vec::new()),
            Some(Ok(_)) => {}
            Some(Err(_)) => {
                log::error(format_args!("the run {}: its answer was not sent", run.id));
                return (State::Failed, Vec::new());
            }
        }
        let end = Instant::now() + Duration::from_secs(DOMAIN_SECONDS.into());
        let Some(proof) = run.unless_stopped(self.ask_proof_in(run, domain)).await else {
            return stopped(Vec::new());
        };
        let entry = |truncated| vec![outcome_entry(domain, truncated, None)];
        // With an answer, the domain has its `proof` line after the match.
        let has_line = proof.is_ok();
        let refused = match proof {
            Ok(proof) => match self.write_run_proof(run, domain, &proof) {
                None => return (State::Failed, Vec::new()),
                Some(_) if state_of(&proof) == State::Proved => None,
                Some(line) if line.lapsed => Some(Reason::ProofLapsed.into()),
                Some(_) => Some(Reason::NotProved.into()),
            },
            Err(NoProof::Refused(refused)) => Some(refused),
            Err(NoProof::Record) => return (State::Failed, Vec::new()),
        };
        if let Some(refused) = refused {
            let written = self.write_refused(run, domain, &refused);
            let state = if written {
                State::Completed
            } else {
                State::Failed
            };
            let domains = if written || has_line {
                entry(false)
            } else {
                Vec::new()
            };
            return (state, domains);
        }
        // Every name server is asked for the records of the domain itself. For the other names, the
        // first usable answer counts.
        let ask = |name: String, record: RecordType| async move {
            if name == domain {
                ask_agreed(&self.lookup, &run.id, name, record).await
            } else {
                ask_resolve(&self.lookup, &run.id, name, record).await
            }
        };
        let checks = self.outside.run(domain, selectors, end, ask);
        let Some(judged) = run.unless_stopped(checks).await else {
            return stopped(entry(false));
        };
        if !self.write_checks(run, domain, judged.lines) {
            return (State::Failed, entry(judged.truncated));
        }
        let writes_end = end + Duration::from_secs(WRITE_SECONDS.into());
        let (state, found) = self.find_hosts(run, domain, ranges, end, writes_end).await;
        // Only a search that came to its end has counts, and with them the word of its time.
        let truncated = judged.truncated || found.as_ref().is_some_and(|(cut, _)| *cut);
        let summary = found.as_ref().map(|(_, summary)| summary);
        (state, vec![outcome_entry(domain, truncated, summary)])
    }

    /// Searches for the hosts of a domain until `end` and writes their lines until `writes_end`. It gives
    /// the state of the run and, unless a stop or a failed write ended the search, whether the time cut
    /// it and what it found.
    async fn find_hosts(
        &self,
        run: &DomainRun,
        domain: &str,
        ranges: &[IpNet],
        end: Instant,
        writes_end: Instant,
    ) -> (State, Option<(bool, Summary)>) {
        let last = match self.recorded_hosts(domain) {
            Ok(last) => last,
            Err(e) => {
                log::error(format_args!("the run {}: reading the hosts: {e}", run.id));
                return (State::Failed, None);
            }
        };
        let finder = &self.outside.finder;
        let write = |host: &str, line: HostLine| self.write_host(run, domain, host, line);
        let ask = Lookups {
            gateway: self,
            run: &run.id,
            domain,
        };
        let late = || Instant::now() >= writes_end;
        let search = finder.search(domain, ranges, &last, end, &ask);
        let (written, found) = match run.unless_stopped(search).await {
            None => (
                finder.write_stopped(&last, &BTreeSet::new(), late, write),
                None,
            ),
            Some(found) => {
                let stopped = || *run.stop.borrow();
                let written = finder.write(found.lines, &last, stopped, late, write);
                (written, Some((found.truncated, found.summary)))
            }
        };
        match written {
            Written::All => (State::Completed, found),
            Written::Late => (State::Completed, found.map(|(_, summary)| (true, summary))),
            Written::Stopped => (State::Stopped, None),
            Written::Failed => (State::Failed, None),
        }
    }

    /// The hosts of a domain that the record has.
    fn recorded_hosts(&self, domain: &str) -> Result<Hosts, String> {
        let mut hosts = Hosts::new(domain);
        let mut folded = Ok(());
        self.read_record(|line| {
            if folded.is_ok() {
                folded = hosts.add(&line);
            }
        })
        .map_err(|e| e.to_string())?;
        folded.map_err(|e| e.to_string())?;
        Ok(hosts)
    }

    /// Writes one line of a host, and says whether the write worked.
    fn write_host(&self, run: &DomainRun, domain: &str, host: &str, line: HostLine) -> bool {
        let target = format!("{domain}/{host}");
        match line {
            HostLine::Check(line) => self.write_check(run, target, line),
            HostLine::Found(host) => {
                let entry = Entry {
                    kind: Kind::Discovery,
                    target: Some(target),
                    outputs: json!(host),
                    state: None,
                };
                self.write_run_line(&run.id, DISCOVERY, json!({}), entry)
                    .is_some()
            }
        }
    }

    /// Writes the `proof` line of a domain in a run.
    fn write_run_proof(
        &self,
        run: &DomainRun,
        domain: &str,
        proof: &DnsProof,
    ) -> Option<ProofLine> {
        let action = match run.job {
            Job::Daily => DAILY,
            Job::Discover { .. } => BEFORE_RUN,
        };
        self.write_result(Some(&run.id), action, domain, proof)
    }

    /// Writes the `check` lines of a domain, and says whether every write worked. The first one that
    /// fails is the last one.
    fn write_checks(&self, run: &DomainRun, domain: &str, lines: Vec<CheckLine>) -> bool {
        let mut lines = lines.into_iter();
        lines.all(|line| self.write_check(run, domain.to_owned(), line))
    }

    fn write_check(&self, run: &DomainRun, target: String, line: CheckLine) -> bool {
        let entry = Entry {
            kind: Kind::Check,
            target: Some(target),
            outputs: line.outputs,
            state: Some(line.state),
        };
        self.write_run_line(&run.id, OUTSIDE_CHECK, json!({}), entry)
            .is_some()
    }

    /// Writes the `refusal` line of one domain of a run, and says whether the write worked.
    fn write_refused(&self, run: &DomainRun, domain: &str, refused: &Refused) -> bool {
        let entry = Entry {
            kind: Kind::Refusal,
            target: Some(domain.to_owned()),
            outputs: refused.outputs(),
            state: None,
        };
        let inputs = request_inputs(&run.caller, &run.request);
        self.write_run_line(&run.id, run.operation(), inputs, entry)
            .is_some()
    }

    /// Writes the `outcome` line of a run, and says whether the write worked.
    fn write_outcome(&self, run: &DomainRun, state: State, domains: &[Value]) -> bool {
        let entry = Entry {
            kind: Kind::Outcome,
            target: run.target(),
            outputs: outcome_outputs(state, domains),
            state: Some(state),
        };
        self.write_run_line(&run.id, RUN, json!({}), entry)
            .is_some()
    }

    /// Ends a run: writes its `outcome` line, frees its place and starts the waiting run. When the
    /// line cannot be written, it tries `failed` once. When that fails too, the record takes no line,
    /// so the waiting run does not start. Without `ended`, the thread of the run panicked, and the
    /// next start of the gateway writes the line. A run that has no running place any more changes
    /// nothing.
    fn leave(self: &Arc<Self>, id: &str, ended: Option<(State, &[Value])>) {
        let mut places = self.domain_runs.lock();
        let Some(run) = places.running.clone().filter(|run| run.id == id) else {
            return;
        };
        let written = ended.is_none_or(|(state, domains)| {
            self.write_outcome(&run, state, domains)
                || (state != State::Failed && self.write_outcome(&run, State::Failed, domains))
        });
        places.running = None;
        let Some(next) = places.waiting.take() else {
            return;
        };
        if *next.stop.borrow() {
            self.write_outcome(&next, State::Stopped, &[]);
        } else if written {
            self.begin(&mut places, next);
        } else {
            self.write_outcome(&next, State::Failed, &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use domain::hosts::Host;

    use crate::tests::{test_gateway, test_gateway_with};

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

    fn run(id: &str) -> DomainRun {
        DomainRun {
            id: id.into(),
            caller: Caller {
                uid: 0,
                user: None,
                role: None,
            },
            request: json!({ "op": DOMAIN_DAILY }),
            domains: vec!["a.example".into(), "b.example".into()],
            job: Job::Daily,
            stop: watch::Sender::new(false),
        }
    }

    /// A `discover` of `a.example`.
    fn discover(id: &str) -> DomainRun {
        DomainRun {
            request: json!({ "op": DISCOVER }),
            job: Job::Discover {
                domain: "a.example".into(),
                ranges: Vec::new(),
                selectors: Vec::new(),
                answered: watch::Sender::new(false),
            },
            ..run(id)
        }
    }

    /// The ids of the running and the waiting run.
    fn places(gateway: &Gateway) -> (Option<String>, Option<String>) {
        let places = gateway.domain_runs.lock();
        let id = |place: &Option<Arc<DomainRun>>| place.as_ref().map(|run| run.id.clone());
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

        // A `discover` whose check lines cannot be written is failed and not stopped.
        let (gateway, dir, _) = gateway("discover-lines");
        let run = discover("r1");
        run.stop.send_replace(true);
        fs::remove_dir_all(&gateway.config.record).unwrap();
        let answered = watch::Sender::new(true);
        let work = gateway.check_settings_of(&run, "a.example", &[], &[], &answered);
        let ended = runtime().unwrap().block_on(work);
        assert_eq!(ended, (State::Failed, Vec::new()));
        fs::remove_dir_all(dir).unwrap();

        // So is one that can read the hosts of the record and write no line of them. No service answers,
        // so the known alias gets a check that failed. Each line needs a file of its own, and the closed
        // folder takes none.
        if nix::unistd::geteuid().is_root() {
            crate::skip::skip("root writes to a folder of any mode");
            return;
        }
        let (gateway, dir) = test_gateway_with("discover-host-lines", 1);
        let run = discover("r1");
        write_alias(&gateway, &run);
        let mode = |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(&gateway.config.record, mode).unwrap();
        };
        mode(0o500);
        let end = Instant::now() + Duration::from_secs(1800);
        let work = gateway.find_hosts(&run, "a.example", &[], end, end);
        let ended = runtime().unwrap().block_on(work);
        assert_eq!(ended, (State::Failed, None));
        mode(0o700);
        assert_eq!(lines(&gateway).len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Writes a line of `www.a.example`, which is an alias.
    fn write_alias(gateway: &Gateway, run: &DomainRun) {
        let host = Host {
            names: vec!["www.a.example".into(), "lb.example".into()],
            cname: Some("lb.example".into()),
            addresses: Vec::new(),
            sources: BTreeSet::new(),
            wildcard_certificate: false,
            new: true,
            gone: false,
        };
        let line = HostLine::Found(host);
        assert!(gateway.write_host(run, "a.example", "www.a.example", line));
    }

    /// The search itself has time, so only the writes are late.
    #[test]
    fn no_host_line_is_written_after_the_time_of_the_writes() {
        for (stop, state) in [(false, State::Completed), (true, State::Stopped)] {
            let (gateway, dir, _) = gateway("discover-late");
            let run = discover("r1");
            write_alias(&gateway, &run);
            run.stop.send_replace(stop);
            let now = Instant::now();
            let end = now + Duration::from_secs(1800);
            let work = gateway.find_hosts(&run, "a.example", &[], end, now);
            let (ended, found) = runtime().unwrap().block_on(work);
            let truncated = found.map(|(truncated, _)| truncated);
            assert_eq!((ended, truncated), (state, (!stop).then_some(true)));
            assert_eq!(lines(&gateway).len(), 1);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The domain has no token, so its `refusal` line shows that the run went on to its first lookup.
    #[test]
    fn a_passive_run_asks_nothing_before_its_answer() {
        let entry = json!([outcome_entry("a.example", false, None)]);
        let refusal = r#"refusal r1 - "a.example""#.to_owned();
        let check = r#"check r1 not_checked "a.example""#.to_owned();
        for (event, expected) in [
            (
                "answered",
                vec![refusal, format!("outcome r1 completed {entry}")],
            ),
            (
                "stop",
                [vec![check; 9], vec!["outcome r1 stopped []".into()]].concat(),
            ),
            ("nothing", vec!["outcome r1 failed []".into()]),
        ] {
            let (gateway, dir, start) = gateway("discover-answer");
            assert_eq!(gateway.enter(discover("r1"))["run"], "r1");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            let own = Arc::clone(&gateway);
            runtime.spawn(async move {
                tokio::time::sleep(ANSWERED_TIME - Duration::from_secs(1)).await;
                assert_eq!(lines(&own), [r#"intent r1 - "a.example""#]);
                match event {
                    "answered" => {
                        // The answer of another run changes nothing.
                        own.domain_runs.answered("r2");
                        own.domain_runs.answered("r1");
                    }
                    "stop" => own.domain_runs.stop(),
                    _ => {}
                }
            });
            let work = start.started.lock().unwrap().remove(0);
            work(runtime);
            assert_eq!(lines(&gateway)[1..], expected, "{event}");
            assert_eq!(places(&gateway), (None, None));
            fs::remove_dir_all(dir).unwrap();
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
