//! The client of the lookup service against a fake service on a Unix socket in a temporary folder.

#[cfg(target_os = "linux")]
#[path = "support/backlog.rs"]
mod backlog;
#[path = "support/fake_lookup.rs"]
mod fake_lookup;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use domain::lookup::{
    Answers, MAX_DETAIL, MAX_RESPONSE, Rcode, RecordType, Refusal, Request, Resolved, Response,
};
use domain::reasons::Reason;
use fake_lookup::FakeLookup;
use gateway::lookup_client::{ANSWER_TIME, LookupClient, LookupError, MAX_CONNECTIONS};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

const RUN: &str = "r0123456789abcdef";
/// How long a test waits for something that must happen.
const PATIENCE: Duration = Duration::from_secs(20);
/// How long a test watches that something does not happen.
const WATCH: Duration = Duration::from_millis(200);

/// A folder that is removed at the end of the test. Its path is short, because the path of a Unix
/// socket has a limit of about 100 bytes.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("lc-{}-{n}", std::process::id()));
        std::fs::create_dir(&path).expect("a new folder");
        Folder(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("s")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn resolve() -> Request {
    Request::Resolve {
        run: Some(RUN.into()),
        name: "example.org".into(),
        types: vec![RecordType::Txt],
    }
}

fn end_run() -> Request {
    Request::EndRun { run: RUN.into() }
}

/// The answer to [`resolve`], under this name.
fn resolved(name: &str) -> Response {
    Response::Resolved(Resolved {
        name: name.into(),
        rcode: Rcode::Noerror,
        error: None,
        answers: Answers {
            txt: Some(vec!["v=spf1 -all".into()]),
            ..Answers::default()
        },
    })
}

/// Asks once, while the service sends these bytes and closes.
async fn sent(request: Request, bytes: &[u8]) -> Result<Response, LookupError> {
    let folder = Folder::new();
    let service = FakeLookup::bind(&folder.socket());
    let client = LookupClient::new(folder.socket());
    let serve = async {
        let mut call = service.accept().await;
        assert_eq!(call.request, request);
        call.send(bytes).await;
    };
    let both = async { tokio::join!(client.ask(&request), serve).0 };
    timeout(PATIENCE, both).await.expect("a result")
}

/// Asserts the reason and the limit of the detail, and returns the detail.
fn failed(result: Result<Response, LookupError>, reason: Reason) -> String {
    let error = result.expect_err("an error");
    assert_eq!(error.reason, reason, "{}", error.detail);
    assert!(!error.detail.is_empty());
    assert!(error.detail.chars().count() <= MAX_DETAIL);
    error.detail
}

#[tokio::test]
async fn the_responses_of_the_service() {
    let busy = Response::refused(Refusal::Busy, Some("another run has an open request"));
    for (request, response) in [
        (resolve(), resolved("example.org")),
        (end_run(), Response::Ended),
        // A refusal is a response.
        (resolve(), busy),
        (end_run(), Response::refused(Refusal::BadRequest, None)),
    ] {
        let line = format!("{}\n", response.to_line().expect("line"));
        assert_eq!(sent(request, line.as_bytes()).await, Ok(response));
    }
}

#[tokio::test]
async fn a_bad_response_is_lookup_bad_output() {
    let long_key = format!("{{\"ok\":true,\"{}\":1}}\n", "k".repeat(1000));
    let detail = failed(
        sent(end_run(), long_key.as_bytes()).await,
        Reason::LookupBadOutput,
    );
    // The parse error repeats the key, cut to the limit.
    assert_eq!(detail.chars().count(), MAX_DETAIL);

    // A character that a terminal acts on or does not show comes as text.
    let hostile = r#"{"ok":true,"\u001b[2K\u202e":1}"#.to_owned() + "\n";
    let detail = failed(
        sent(end_run(), hostile.as_bytes()).await,
        Reason::LookupBadOutput,
    );
    assert!(!detail.contains(['\u{1b}', '\u{202e}']), "{detail:?}");
    assert!(detail.contains(r"\u{1b}[2K\u{202e}"), "{detail:?}");

    let other = format!("{}\n", resolved("example.net").to_line().expect("line"));
    let too_long = vec![b' '; MAX_RESPONSE + 1];
    for bytes in [
        other.as_bytes(),
        b"{\"ok\":true}\n",
        b"text\n",
        b"\n",
        &too_long,
    ] {
        failed(sent(resolve(), bytes).await, Reason::LookupBadOutput);
    }
}

#[tokio::test]
async fn a_response_at_the_limit_is_read() {
    let mut line = resolved("example.org")
        .to_line()
        .expect("line")
        .into_bytes();
    line.resize(MAX_RESPONSE, b' ');
    line.push(b'\n');
    assert_eq!(sent(resolve(), &line).await, Ok(resolved("example.org")));
}

#[tokio::test]
async fn no_service_or_no_whole_response_is_lookup_unavailable() {
    let folder = Folder::new();
    let client = LookupClient::new(folder.socket());
    failed(client.ask(&resolve()).await, Reason::LookupUnavailable);
    // The socket of a service that is gone.
    drop(FakeLookup::bind(&folder.socket()));
    assert!(folder.socket().exists());
    failed(client.ask(&resolve()).await, Reason::LookupUnavailable);
    // An end before the response, and one inside it.
    for bytes in [&b""[..], b"{\"ok\":tr", b"{\"ok\":true}"] {
        failed(sent(end_run(), bytes).await, Reason::LookupUnavailable);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_full_backlog_is_lookup_unavailable_at_once() {
    let folder = Folder::new();
    let _full = backlog::full_backlog(&folder.socket()).await;
    let client = LookupClient::new(folder.socket());
    let result = timeout(PATIENCE, client.ask(&end_run())).await;
    failed(result.expect("a result"), Reason::LookupUnavailable);
}

/// The clock of the test goes on by itself while every task waits.
#[tokio::test(start_paused = true)]
async fn a_silent_service_is_lookup_unavailable_after_90_seconds() {
    let folder = Folder::new();
    let service = FakeLookup::bind(&folder.socket());
    let client = LookupClient::new(folder.socket());
    let start = Instant::now();
    let request = end_run();
    let ask = async {
        let result = client.ask(&request).await;
        (result, start.elapsed())
    };
    let silent = async {
        let mut call = service.accept().await;
        call.closed().await;
    };
    let ((result, waited), ()) = tokio::join!(ask, silent);
    failed(result, Reason::LookupUnavailable);
    assert!(waited >= ANSWER_TIME, "{waited:?}");
    assert!(waited < ANSWER_TIME + Duration::from_secs(1), "{waited:?}");
}

/// The wait for a free connection counts toward the 90 seconds, and its end has a text of its own.
#[tokio::test(start_paused = true)]
async fn the_wait_for_a_connection_has_the_same_limit() {
    let folder = Folder::new();
    let _service = FakeLookup::bind(&folder.socket());
    let client = Arc::new(LookupClient::new(folder.socket()));
    let start = Instant::now();
    let asks = ask_at_once(&client, MAX_CONNECTIONS + 1);
    let mut details = Vec::new();
    for ask in asks {
        let result = ask.await.expect("the task");
        details.push(failed(result, Reason::LookupUnavailable));
    }
    let count = |text| details.iter().filter(|d| d.contains(text)).count();
    assert_eq!(count("no response"), MAX_CONNECTIONS, "{details:?}");
    assert_eq!(count("no free connection"), 1, "{details:?}");
    let waited = start.elapsed();
    assert!(waited < ANSWER_TIME + Duration::from_secs(1), "{waited:?}");
}

type Ask = tokio::task::JoinHandle<Result<Response, LookupError>>;

/// Starts this many requests in tasks of their own.
fn ask_at_once(client: &Arc<LookupClient>, count: usize) -> Vec<Ask> {
    (0..count)
        .map(|_| {
            let client = Arc::clone(client);
            tokio::spawn(async move { client.ask(&end_run()).await })
        })
        .collect()
}

#[tokio::test]
async fn at_most_16_connections_are_open() {
    let folder = Folder::new();
    let service = FakeLookup::bind(&folder.socket());
    let client = Arc::new(LookupClient::new(folder.socket()));
    let asks = ask_at_once(&client, MAX_CONNECTIONS + 1);
    let mut calls = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let call = timeout(PATIENCE, service.accept()).await;
        calls.push(call.expect("a connection"));
    }
    assert!(timeout(WATCH, service.accept()).await.is_err());
    // One ends, and the last request goes on.
    calls.remove(0).answer(&Response::Ended).await;
    let last = timeout(PATIENCE, service.accept()).await;
    calls.push(last.expect("the last connection"));
    for call in &mut calls {
        call.answer(&Response::Ended).await;
    }
    for ask in asks {
        assert_eq!(ask.await.expect("the task"), Ok(Response::Ended));
    }
}

#[tokio::test]
async fn a_dropped_request_closes_its_connection_and_frees_its_slot() {
    let folder = Folder::new();
    let service = FakeLookup::bind(&folder.socket());
    let client = Arc::new(LookupClient::new(folder.socket()));
    let asks = ask_at_once(&client, MAX_CONNECTIONS);
    let mut calls = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let call = timeout(PATIENCE, service.accept()).await;
        calls.push(call.expect("a connection"));
    }
    for ask in &asks {
        ask.abort();
    }
    for call in &mut calls {
        timeout(PATIENCE, call.closed()).await.expect("a close");
    }
    // Every slot is free again.
    let asks = ask_at_once(&client, MAX_CONNECTIONS);
    for _ in 0..MAX_CONNECTIONS {
        let call = timeout(PATIENCE, service.accept()).await;
        call.expect("a connection").answer(&Response::Ended).await;
    }
    for ask in asks {
        assert_eq!(ask.await.expect("the task"), Ok(Response::Ended));
    }
}

#[tokio::test]
async fn a_new_service_on_the_same_path_is_reached() {
    let folder = Folder::new();
    let client = Arc::new(LookupClient::new(folder.socket()));
    for _ in 0..2 {
        let service = FakeLookup::bind(&folder.socket());
        let ask = ask_at_once(&client, 1).remove(0);
        let call = timeout(PATIENCE, service.accept()).await;
        call.expect("a connection").answer(&Response::Ended).await;
        assert_eq!(ask.await.expect("the task"), Ok(Response::Ended));
        drop(service);
        failed(client.ask(&end_run()).await, Reason::LookupUnavailable);
    }
}

/// The service drops the request of a caller that closes its side.
#[tokio::test]
async fn the_client_keeps_its_side_open_until_the_response() {
    let folder = Folder::new();
    let service = FakeLookup::bind(&folder.socket());
    let client = Arc::new(LookupClient::new(folder.socket()));
    let ask = ask_at_once(&client, 1).remove(0);
    let call = timeout(PATIENCE, service.accept()).await;
    let mut call = call.expect("a connection");
    assert!(timeout(WATCH, call.closed()).await.is_err());
    call.answer(&Response::Ended).await;
    assert_eq!(ask.await.expect("the task"), Ok(Response::Ended));
    timeout(PATIENCE, call.closed()).await.expect("a close");
}

/// A runtime of one thread, as each thread of the gateway that asks the service has.
fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The threads of the gateway share one client, each with a runtime of its own.
#[test]
fn a_permit_released_on_one_thread_wakes_a_call_on_another() {
    let folder = Folder::new();
    let client = Arc::new(LookupClient::new(folder.socket()));
    let service_runtime = runtime();
    let service = service_runtime.block_on(async { FakeLookup::bind(&folder.socket()) });
    let holder = thread::spawn({
        let client = Arc::clone(&client);
        move || {
            runtime().block_on(async {
                let mut results = Vec::new();
                for ask in ask_at_once(&client, MAX_CONNECTIONS) {
                    results.push(ask.await.expect("the task"));
                }
                results
            })
        }
    });
    let waited = service_runtime.block_on(async {
        let mut calls = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let call = timeout(PATIENCE, service.accept()).await;
            calls.push(call.expect("a connection"));
        }
        let waiter = thread::spawn(move || runtime().block_on(client.ask(&end_run())));
        assert!(timeout(WATCH, service.accept()).await.is_err());
        calls.remove(0).answer(&Response::Ended).await;
        let last = timeout(PATIENCE, service.accept()).await;
        calls.push(last.expect("the last connection"));
        for call in &mut calls {
            call.answer(&Response::Ended).await;
        }
        waiter
    });
    assert_eq!(waited.join().expect("the waiter"), Ok(Response::Ended));
    let held = holder.join().expect("the holder");
    assert_eq!(held, vec![Ok(Response::Ended); MAX_CONNECTIONS]);
}

/// The `stop` of the gateway comes from a thread without a runtime.
#[test]
fn a_stop_from_a_plain_thread_ends_a_pending_ask() {
    let folder = Folder::new();
    let client = LookupClient::new(folder.socket());
    let service_runtime = runtime();
    let service = service_runtime.block_on(async { FakeLookup::bind(&folder.socket()) });
    let (stop, mut stopped) = watch::channel(false);
    let run = thread::spawn(move || {
        let request = end_run();
        runtime().block_on(async {
            tokio::select! {
                _ = client.ask(&request) => false,
                _ = stopped.wait_for(|stopped| *stopped) => true,
            }
        })
    });
    service_runtime.block_on(async {
        let call = timeout(PATIENCE, service.accept()).await;
        let mut call = call.expect("a connection");
        assert!(timeout(WATCH, call.closed()).await.is_err());
        let sender = thread::spawn(move || stop.send(true).expect("the run listens"));
        sender.join().expect("the sender");
        timeout(PATIENCE, call.closed()).await.expect("a close");
    });
    assert!(run.join().expect("the run"), "the stop ended the call");
}

/// A gateway that is killed between its connect and its write leaves an empty connection.
#[tokio::test]
#[should_panic(expected = "no request line: Cut")]
async fn the_fake_service_skips_an_empty_connection_and_fails_on_a_cut_line() {
    let folder = Folder::new();
    let service = FakeLookup::bind(&folder.socket());
    // Both connections wait in the backlog until the service accepts.
    let empty = UnixStream::connect(folder.socket()).await.expect("connect");
    drop(empty);
    let mut cut = UnixStream::connect(folder.socket()).await.expect("connect");
    cut.write_all(b"{\"op\"").await.expect("write");
    drop(cut);
    // Without a panic, the test fails, so a wait that ends needs no check of its own.
    let _ = timeout(PATIENCE, service.accept()).await;
}
