//! A gateway in a temporary folder with a fake lookup service, for the tests of the domain
//! operations. The folder holds everything that the gateway reads, so no test reaches a real service,
//! server or domain.

// Not every test file uses every function.
#![allow(dead_code)]

#[path = "fake_lookup.rs"]
mod fake_lookup;
#[path = "whole_lines.rs"]
mod whole_lines;

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use domain::lookup::{
    Answer, Answers, DnsProof, ProofError, Rcode, RecordType, Request, ResolveError, Resolved,
    Response, ServerAnswer,
};
use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;
use tokio::time::timeout;

pub use fake_lookup::{Call, FakeLookup};
pub use whole_lines::whole_lines;

/// How long a test waits for something that must happen.
pub const PATIENCE: Duration = Duration::from_secs(20);
/// How long a test watches that something does not happen.
pub const WATCH: Duration = Duration::from_millis(200);
/// A group that no test machine has.
pub const NO_GROUP: &str = "seawall-test-no-such-group";

/// The first word that `id` prints with this option.
fn id(option: &str) -> String {
    let out = Command::new("id").arg(option).output().expect("id");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).expect("text");
    text.trim().to_owned()
}

/// The primary group of the test user.
pub fn group() -> String {
    id("-gn")
}

/// A `[[domain]]` table for each name.
pub fn scope(domains: &[&str]) -> String {
    let table = |name: &&str| format!("[[domain]]\nname = \"{name}\"\n");
    domains.iter().map(table).collect()
}

/// A temporary folder, removed at the end of the test. Its path is short, because the path of a Unix
/// socket has a limit of about 100 bytes.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("gd-{}-{n}", std::process::id()));
        fs::create_dir(&path).expect("a new folder");
        Folder(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A gateway, killed when it is dropped.
pub struct Gateway {
    child: Child,
    operators: String,
    approvers: String,
    arguments: Vec<String>,
    // Dropped after the process is killed.
    pub folder: Folder,
}

impl Gateway {
    /// A running gateway whose scope file holds these domains. The test user is an approver.
    pub fn start(domains: &[&str]) -> Self {
        Gateway::start_with(domains, NO_GROUP, &group(), &[])
    }

    /// The same with these groups and more arguments.
    pub fn start_with(
        domains: &[&str],
        operators: &str,
        approvers: &str,
        arguments: &[&str],
    ) -> Self {
        let folder = Folder::new();
        fs::write(folder.path("scope.toml"), scope(domains)).expect("the scope file");
        let arguments: Vec<String> = arguments.iter().map(|a| a.to_string()).collect();
        let command = command(&folder, operators, approvers, &arguments);
        let child = launch(command, &folder.path("s"));
        Gateway {
            child,
            operators: operators.into(),
            approvers: approvers.into(),
            arguments,
            folder,
        }
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Kills the gateway and starts it again on the same folder.
    pub fn restart(&mut self) {
        self.kill();
        self.child = launch(self.command(), &self.folder.path("s"));
    }

    /// Kills the gateway, starts it again and gives the exit code and the standard error of a start
    /// that fails.
    pub fn failed_restart(&mut self) -> (Option<i32>, String) {
        self.kill();
        let mut child = self
            .command()
            .stderr(Stdio::piped())
            .spawn()
            .expect("a gateway");
        let start = Instant::now();
        while child.try_wait().expect("a state").is_none() {
            if start.elapsed() > PATIENCE {
                let _ = child.kill();
                panic!("the gateway did not exit");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().expect("the output");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.code(), stderr)
    }

    fn command(&self) -> Command {
        command(
            &self.folder,
            &self.operators,
            &self.approvers,
            &self.arguments,
        )
    }

    pub fn write_scope(&self, text: &str) {
        fs::write(self.folder.path("scope.toml"), text).expect("the scope file");
    }

    /// Sends one request on a connection of its own.
    pub fn send(&self, request: &Value) -> Value {
        send(&self.folder.path("s"), request)
    }

    /// The fake lookup service of this gateway.
    pub fn service(&self) -> Service {
        Service::new(&self.folder.path("l"))
    }

    pub fn record(&self) -> PathBuf {
        self.folder.path("record")
    }

    /// Moves the record folder away and sends a request of another operation, whose line then cannot
    /// be written. It gives the new place of the folder.
    pub fn lose_record(&self) -> PathBuf {
        let saved = self.folder.path("saved");
        fs::rename(self.record(), &saved).expect("the record folder");
        let answer = self.send(&json!({ "op": "status" }));
        assert_eq!(answer, record_failed());
        saved
    }

    /// The lines of the record.
    pub fn lines(&self) -> Vec<Value> {
        whole_lines(PATIENCE, || evidence::read_all(self.record())).expect("the record")
    }

    /// The fields of the lines that a caller of the record reads: without the ones that every line
    /// has alike or that differ in each run of the test.
    pub fn bare_lines(&self) -> Vec<Value> {
        self.lines().iter().map(bare).collect()
    }

    /// Waits until the record has this many `outcome` lines, and gives its bare lines.
    pub fn after_outcomes(&self, count: usize) -> Vec<Value> {
        let start = Instant::now();
        loop {
            let lines = self.bare_lines();
            let outcomes = lines.iter().filter(|line| line["kind"] == "outcome");
            if outcomes.count() >= count {
                return lines;
            }
            assert!(start.elapsed() < PATIENCE, "{lines:#?}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Adds a domain and gives its token.
    pub fn add(&self, domain: &str) -> String {
        let answer = self.send(&add(domain));
        assert_eq!(answer["ok"], true, "{answer}");
        let value = answer["value"].as_str().expect("a value");
        let token = value.strip_prefix("seawall-proof=").expect("a token");
        token.to_owned()
    }

    /// Ends the gateway and checks its record with the independent verifier.
    pub fn verify(mut self) {
        self.kill();
        let verifier = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/verify_chain.py");
        let out = Command::new("python3")
            .arg(verifier)
            .arg(self.record())
            .output()
            .expect("python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("verify_chain: OK "), "{stdout}");
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.kill();
    }
}

fn command(folder: &Folder, operators: &str, approvers: &str, arguments: &[String]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-gatewayd"));
    for (argument, name) in [
        ("--socket", "s"),
        ("--record", "record"),
        ("--scope", "scope.toml"),
        ("--approvers", "approvers"),
        ("--approvers-revoked", "approvers-revoked"),
        ("--read-key", "read-key"),
        ("--config", "config.toml"),
        ("--executor-socket", "x"),
        ("--lookup-socket", "l"),
    ] {
        command.arg(argument).arg(folder.path(name));
    }
    command
        .args(["--installation", "test-install"])
        .args(["--operators-group", operators])
        .args(["--approvers-group", approvers])
        .args(arguments)
        .stdin(Stdio::null());
    command
}

/// Starts a gateway and waits until its socket answers.
fn launch(mut command: Command, socket: &Path) -> Child {
    let mut child = command.spawn().expect("a gateway");
    let start = Instant::now();
    while UnixStream::connect(socket).is_err() {
        if let Some(status) = child.try_wait().expect("a state") {
            panic!("the gateway exited at start: {status}");
        }
        if start.elapsed() > PATIENCE {
            let _ = child.kill();
            panic!("the gateway did not listen");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child
}

fn send(socket: &Path, request: &Value) -> Value {
    let start = Instant::now();
    // The gateway closes a connection over its limit for one user, and a slot of an earlier
    // connection can take a moment to come back.
    loop {
        let mut stream = UnixStream::connect(socket).expect("a connection");
        // macOS refuses the option when the gateway has closed the connection already.
        let _ = stream.set_read_timeout(Some(PATIENCE));
        let _ = stream.write_all(format!("{request}\n").as_bytes());
        let mut line = String::new();
        let read = BufReader::new(&stream).read_line(&mut line);
        if read.is_ok_and(|bytes| bytes > 0) {
            return serde_json::from_str(&line).expect("an answer");
        }
        assert!(start.elapsed() < PATIENCE, "no answer to {request}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// A line without `v`, `installation`, `seq`, `time`, `component` and `prev`.
fn bare(line: &Value) -> Value {
    assert_eq!(line["component"], "gateway", "{line}");
    let mut line = line.clone();
    let fields = line.as_object_mut().expect("an object");
    for key in ["v", "installation", "seq", "time", "component", "prev"] {
        assert!(fields.remove(key).is_some(), "{key}");
    }
    line
}

pub fn add(domain: &str) -> Value {
    json!({ "op": "domain_add", "domain": domain, "proof": "dns" })
}

pub fn prove(domain: &str) -> Value {
    json!({ "op": "domain_prove", "domain": domain })
}

pub fn daily() -> Value {
    json!({ "op": "domain_daily" })
}

pub fn discover(domain: &str) -> Value {
    json!({ "op": "discover", "domain": domain })
}

/// The answer when a record line cannot be written.
pub fn record_failed() -> Value {
    json!({ "ok": false, "error": "record_failed" })
}

/// Asserts the refusal of an operation, with a `detail` that is a text or null, and gives it.
pub fn refused(answer: &Value, reason: &str) -> Option<String> {
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(answer["error"], reason, "{answer}");
    assert!(answer["fingerprint"].is_string(), "{answer}");
    let detail = answer.get("detail").expect("a detail");
    assert!(detail.is_null() || detail.is_string(), "{answer}");
    detail.as_str().map(str::to_owned)
}

/// The answer to a `proof_dns`: what each server of the domain says, by name.
pub fn proof(domain: &str, error: Option<ProofError>, servers: &[(&str, Answer)]) -> Response {
    let servers = servers.iter().zip(1u8..);
    Response::Proof(DnsProof {
        domain: domain.into(),
        error,
        servers: servers
            .map(|((name, answer), n)| ServerAnswer {
                name: name.to_string(),
                address: Some([192, 0, 2, n].into()),
                answer: *answer,
            })
            .collect(),
        cname: None,
    })
}

/// The answer of a domain whose name servers all give the token.
pub fn good(domain: &str) -> Response {
    proof(
        domain,
        None,
        &[
            ("ns1.example", Answer::Token),
            ("ns2.example", Answer::Token),
        ],
    )
}

/// The answer of a domain with a name server that lacks the token.
pub fn bad(domain: &str) -> Response {
    proof(
        domain,
        None,
        &[
            ("ns1.example", Answer::Token),
            ("ns2.example", Answer::None),
        ],
    )
}

/// A name, the one type that is asked for, and the operation that asks.
pub type Question = (String, RecordType, &'static str);

/// The answer to a `resolve` or a `resolve_agreed` of one type, with these records.
pub fn resolved(
    name: &str,
    rcode: Rcode,
    error: Option<ResolveError>,
    answers: Answers,
) -> Response {
    Response::Resolved(Resolved {
        name: name.into(),
        rcode,
        error,
        answers,
    })
}

/// The answer that the name has no record of the type.
pub fn no_record(name: &str, rcode: Rcode, record: RecordType) -> Response {
    let mut answers = Answers::default();
    match record {
        RecordType::Txt => answers.txt = Some(Vec::new()),
        RecordType::Mx => answers.mx = Some(Vec::new()),
        RecordType::Caa => answers.caa = Some(Vec::new()),
        RecordType::A => answers.a = Some(Vec::new()),
        RecordType::Aaaa => answers.aaaa = Some(Vec::new()),
        RecordType::Cname => answers.cname = Some(None),
        RecordType::Ptr => answers.ptr = Some(Vec::new()),
        RecordType::Ns => panic!("no run asks for it"),
    }
    resolved(name, rcode, None, answers)
}

/// The answer to a TXT question with these texts.
pub fn texts(name: &str, texts: &[&str]) -> Response {
    let answers = Answers {
        txt: Some(texts.iter().map(|text| text.to_string()).collect()),
        ..Answers::default()
    };
    resolved(name, Rcode::Noerror, None, answers)
}

/// The fake lookup service. The test takes each lookup itself and decides what comes back. An
/// `end_run` gets its answer at once, because the time of the one at the end of a run is open.
pub struct Service {
    runtime: Runtime,
    /// The calls whose request has arrived, from a task that accepts every connection. A wait on the
    /// channel can end early and loses no call, but an `accept` that is dropped can lose one.
    calls: mpsc::UnboundedReceiver<Call>,
    lookups: VecDeque<Call>,
}

impl Service {
    fn new(socket: &Path) -> Self {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let lookup = runtime.block_on(async { FakeLookup::bind(socket) });
        let (sender, calls) = mpsc::unbounded_channel();
        runtime.spawn(async move { while sender.send(lookup.accept().await).is_ok() {} });
        Service {
            runtime,
            calls,
            lookups: VecDeque::new(),
        }
    }

    /// Takes the next request, when one comes in this time.
    fn step(&mut self, wait: Duration) -> bool {
        self.runtime.block_on(async {
            let Ok(call) = timeout(wait, self.calls.recv()).await else {
                return false;
            };
            let mut call = call.expect("the task that accepts");
            match call.request {
                Request::EndRun { .. } => call.answer(&Response::Ended).await,
                _ => self.lookups.push_back(call),
            }
            true
        })
    }

    /// Sends a request to the gateway and serves the lookup socket until the answer is there. It
    /// keeps each other lookup for [`Service::proof`] and [`Service::resolve`].
    pub fn during(&mut self, gateway: &Gateway, request: &Value) -> Value {
        let socket = gateway.folder.path("s");
        thread::scope(|scope| {
            let sender = scope.spawn(|| send(&socket, request));
            while !sender.is_finished() {
                self.step(Duration::from_millis(10));
            }
            sender.join().expect("an answer")
        })
    }

    /// Sends a request that asks the service for the end of a run, and closes the connection before
    /// the service answers. So the gateway cannot write its answer.
    pub fn hang_up(&mut self, gateway: &Gateway, request: &Value) {
        let mut stream = UnixStream::connect(gateway.folder.path("s")).expect("a connection");
        stream
            .write_all(format!("{request}\n").as_bytes())
            .expect("a request");
        let call = async { timeout(PATIENCE, self.calls.recv()).await };
        let call = self.runtime.block_on(call);
        let call = call.expect("a lookup").expect("the task that accepts");
        assert!(matches!(call.request, Request::EndRun { .. }));
        drop(stream);
        self.answer(call, &Response::Ended);
    }

    /// Sends a `domain_prove` to the gateway, checks the request that it causes and answers it.
    pub fn prove(
        &mut self,
        gateway: &Gateway,
        domain: &str,
        token: &str,
        response: &Response,
    ) -> Value {
        let line = response.to_line().expect("a line") + "\n";
        self.raw(gateway, &prove(domain), line.as_bytes(), |request| {
            let expected = Request::ProofDns {
                run: None,
                domain: domain.into(),
                token: token.into(),
            };
            assert_eq!(*request, expected);
        })
    }

    /// Sends a request to the gateway and answers the next lookup with these bytes and a close.
    pub fn raw(
        &mut self,
        gateway: &Gateway,
        request: &Value,
        bytes: &[u8],
        check: impl FnOnce(&Request),
    ) -> Value {
        let socket = gateway.folder.path("s");
        thread::scope(|scope| {
            let sender = scope.spawn(|| send(&socket, request));
            self.runtime.block_on(async {
                let call = timeout(PATIENCE, self.calls.recv()).await;
                let mut call = call.expect("a lookup").expect("the task that accepts");
                check(&call.request);
                call.send(bytes).await;
            });
            sender.join().expect("an answer")
        })
    }

    /// The next lookup.
    pub fn lookup(&mut self) -> Call {
        let start = Instant::now();
        loop {
            if let Some(call) = self.lookups.pop_front() {
                return call;
            }
            assert!(start.elapsed() < PATIENCE, "no lookup");
            self.step(Duration::from_millis(10));
        }
    }

    /// The next lookup, which is a `proof_dns` of this run and domain.
    pub fn proof(&mut self, run: &Value, domain: &str) -> Call {
        let call = self.lookup();
        match &call.request {
            Request::ProofDns {
                run: Some(of),
                domain: asked,
                ..
            } => assert_eq!((json!(of), asked.as_str()), (run.clone(), domain)),
            other => panic!("another request: {other:?}"),
        }
        call
    }

    /// The next lookup, which is a `resolve` or a `resolve_agreed` of this run, with the question
    /// that it asks.
    pub fn resolve(&mut self, run: &Value) -> (Call, Question) {
        let call = self.lookup();
        let (of, question) = match &call.request {
            Request::Resolve {
                run: Some(of),
                name,
                types,
            } => {
                let [record] = types[..] else {
                    panic!("not one type: {types:?}");
                };
                (of, (name.clone(), record, "resolve"))
            }
            Request::ResolveAgreed {
                run: Some(of),
                name,
                record_type,
            } => (of, (name.clone(), *record_type, "resolve_agreed")),
            other => panic!("another request: {other:?}"),
        };
        assert_eq!(json!(of), *run);
        (call, question)
    }

    /// Answers this many questions of a run, and gives them in order of the names.
    pub fn resolve_all(
        &mut self,
        run: &Value,
        count: usize,
        answer: impl Fn(&str, RecordType) -> Response,
    ) -> Vec<Question> {
        let mut asked = Vec::new();
        for _ in 0..count {
            let (call, question) = self.resolve(run);
            self.answer(call, &answer(&question.0, question.1));
            asked.push(question);
        }
        asked.sort();
        asked
    }

    /// Answers each lookup until the record has this many `outcome` lines. It gives the bare lines and
    /// the requests.
    pub fn serve(
        &mut self,
        gateway: &Gateway,
        outcomes: usize,
        answer: impl Fn(&Request) -> Response,
    ) -> (Vec<Value>, Vec<Request>) {
        let mut asked = Vec::new();
        let mut last = Instant::now();
        loop {
            while let Some(call) = self.lookups.pop_front() {
                asked.push(call.request.clone());
                let response = answer(&call.request);
                self.answer(call, &response);
                last = Instant::now();
            }
            if self.step(Duration::from_millis(10)) {
                continue;
            }
            let lines = gateway.bare_lines();
            let ended = lines.iter().filter(|line| line["kind"] == "outcome");
            if ended.count() >= outcomes {
                return (lines, asked);
            }
            assert!(last.elapsed() < PATIENCE, "{lines:#?}");
        }
    }

    pub fn answer(&self, mut call: Call, response: &Response) {
        self.runtime.block_on(call.answer(response));
    }

    /// Waits until the gateway closes the connection of a lookup.
    pub fn closed(&self, call: &mut Call) {
        let closed = async { timeout(PATIENCE, call.closed()).await };
        self.runtime.block_on(closed).expect("a close");
    }

    /// Asserts that no request comes for a while.
    pub fn quiet(&mut self) {
        assert!(!self.step(WATCH), "a request came");
        assert!(self.lookups.is_empty(), "a lookup came");
    }

    /// Asserts that no lookup comes for a while.
    pub fn no_lookup(&mut self) {
        let start = Instant::now();
        while start.elapsed() < WATCH {
            self.step(Duration::from_millis(10));
        }
        assert!(self.lookups.is_empty(), "a lookup came");
    }
}

/// Runs the gateway with these arguments only, and gives its exit code and standard error.
pub fn usage(arguments: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seawall-gatewayd"))
        .args(arguments)
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program");
    let mut stderr = String::new();
    let mut pipe = child.stderr.take().expect("the pipe");
    pipe.read_to_string(&mut stderr).expect("text");
    (child.wait().expect("the end").code(), stderr)
}
