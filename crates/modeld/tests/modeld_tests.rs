//! The service and the stand-in, over their sockets. No test needs a model, a secret or a network.

#[path = "../../gateway/tests/support/closed_port.rs"]
mod closed_port;
mod common;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use model::chat;
use model::schema::AnswerError;
use model::templates::TEST_ANSWER;
use model::wire::{
    Called, LocalStatus, MAX_ANSWER, MAX_HEADER, MAX_PROMPT, ModelFile, Refused, Request, Response,
    Status,
};
use model::{Reason, Route};
use modeld::{LIMITS, Limits, Service};
use nix::unistd::Uid;

use closed_port::ClosedPort;
use common::{
    End, Folder, MAX_TOKENS, MODEL, Modeld, NO_FILE, Program, RawServer, Reply, Stub, ask,
    call_request, connect, modeld_command, own_user, plain_settings, prompt, raw_call, read_reply,
    read_rest, send_raw, settings, sha256_hex, stub_command, try_ask, wait_for, wait_old_file,
    wait_socket,
};

/// The refusal of a response.
#[track_caller]
fn refused(response: &Response, reason: Reason, detail: Option<&str>) {
    assert_eq!(*response, Response::refused(reason, detail));
}

#[track_caller]
fn called(reply: &Reply) -> &Called {
    match &reply.response {
        Response::Called(called) => called,
        other => panic!("not an answer: {other:?}"),
    }
}

#[track_caller]
fn local_status(response: Response) -> LocalStatus {
    match response {
        Response::Status(Status { local, .. }) => local,
        other => panic!("not a status: {other:?}"),
    }
}

/// The answer to raw bytes, which must be a refusal.
fn raw_refusal(modeld: &Modeld, bytes: &[u8]) -> Refused {
    let answer = send_raw(&modeld.socket, bytes);
    let line = answer.strip_suffix(b"\n").expect("one line");
    match model::wire::parse_response(line, &Request::Status) {
        Ok(Response::Refused(refused)) => refused,
        other => panic!("not a refusal: {other:?}"),
    }
}

// --- The modes of the stand-in ---------------------------------------------------------------

#[test]
fn each_mode_of_the_stand_in() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start("");
    let body = prompt("an advisory");
    let ask_mode = |mode: &str, more: &str| {
        modeld.write_settings(&plain_settings(&stub.url(mode), more));
        let before = stub.stored().len();
        let reply = modeld.call(&body);
        let stored = stub.stored();
        assert_eq!(stored.len(), before + 1, "{mode}: one request");
        assert_eq!(
            stored[before].line(),
            format!("POST /{mode}/v1/chat/completions HTTP/1.1")
        );
        assert_eq!(stored[before].header("content-type"), ["application/json"]);
        assert_eq!(stored[before].body, body, "{mode}");
        reply
    };

    for (mode, status, length, truncated) in [
        ("ok", 200, None, false),
        ("schema_break", 200, None, false),
        ("bad_json", 200, None, false),
        ("server_error", 500, Some(4096), true),
        ("huge", 200, Some(MAX_ANSWER), true),
    ] {
        let reply = ask_mode(mode, "");
        let called = called(&reply);
        assert_eq!(
            (called.http_status, called.truncated, called.model_file),
            (status, truncated, ModelFile::NotChecked),
            "{mode}"
        );
        if let Some(length) = length {
            assert_eq!(called.body_bytes, length, "{mode}");
            continue;
        }
        let packages = chat::parse(&reply.body).packages;
        if mode == "ok" {
            let expected = model::schema::read(TEST_ANSWER);
            assert!(expected.as_ref().is_ok_and(|list| !list.is_empty()));
            assert_eq!(packages, expected);
        } else {
            assert_eq!(packages, Err(AnswerError::BadOutput), "{mode}");
        }
    }
    let slow = ask_mode("slow", "timeout_seconds = 1");
    refused(&slow.response, Reason::Timeout, None);
    let close = ask_mode("close", "");
    refused(&close.response, Reason::BadResponse, None);
}

#[test]
fn the_body_arrives_byte_for_byte() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start(&plain_settings(&stub.url("ok"), ""));
    let odd = format!(
        "\r\n {{ \"max_tokens\" :{MAX_TOKENS},\t\"x\": [ 1.0, 1e3, \"\\u00e9 \\/ \u{e9} \u{1f980}\" ],\n\
         \"model\":\"{MODEL}\" }} \n"
    )
    .into_bytes();
    let mut longest = prompt("");
    longest.resize(MAX_PROMPT as usize, b' ');
    for body in [&odd, &longest] {
        assert_eq!(called(&modeld.call(body)).http_status, 200);
    }
    let bodies: Vec<_> = stub.stored().into_iter().map(|one| one.body).collect();
    assert_eq!(bodies, [odd, longest]);
}

// --- The refusals and their order ------------------------------------------------------------

#[test]
fn each_refusal_alone() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start(&plain_settings(&stub.url("ok"), ""));

    let mut long = br#"{"op":"status"}"#.to_vec();
    long.resize(MAX_HEADER, b' ');
    long.push(b'\n');
    for (bytes, reason) in [
        (long.as_slice(), Reason::LineTooLong),
        (b"[]\n", Reason::MalformedRequest),
        (b"{\"op\":\"call\"}\n", Reason::MalformedRequest),
        (b"{\"op\":\"stop\"}\n", Reason::UnknownOperation),
    ] {
        let refusal = raw_refusal(&modeld, bytes);
        assert_eq!((refusal.reason, refusal.detail), (reason, None));
    }

    let body = prompt("an advisory");
    let digest = sha256_hex(&fs::read(&modeld.config).expect("the settings"));
    let ask_route = |route, digest: &str, body: &[u8]| {
        let request = call_request(route, digest, body.len() as u64);
        ask(&modeld.socket, &request, body).response
    };
    refused(
        &ask_route(Route::Hosted, &digest, &body),
        Reason::RouteOff,
        None,
    );
    refused(
        &ask_route(Route::Local, NO_FILE, &body),
        Reason::ConfigChanged,
        None,
    );
    let header = raw_call("local", &digest, MAX_PROMPT as usize + 1);
    let refusal = raw_refusal(&modeld, &header);
    assert_eq!(
        (refusal.reason, refusal.detail),
        (Reason::BodyTooLarge, None)
    );
    let other = format!(r#"{{"model":"another","max_tokens":{MAX_TOKENS}}}"#);
    refused(
        &modeld.call(other.as_bytes()).response,
        Reason::RequestFieldsInvalid,
        None,
    );

    for (text, detail) in [
        (plain_settings("http://192.0.2.1/v1", ""), Some("local.url")),
        ("mode =".to_string(), None),
    ] {
        modeld.write_settings(&text);
        refused(&modeld.call(&body).response, Reason::ConfigInvalid, detail);
        refused(&modeld.status(), Reason::ConfigInvalid, detail);
    }
    modeld.write_settings("mode = 'off'");
    refused(&modeld.call(&body).response, Reason::ModelOff, None);
    let config_sha256 = Some(sha256_hex(b"mode = 'off'"));
    assert_eq!(modeld.status(), Response::Off { config_sha256 });
    fs::remove_file(&modeld.config).expect("removed");
    refused(&modeld.call(&body).response, Reason::ModelOff, None);
    let config_sha256 = None;
    assert_eq!(modeld.status(), Response::Off { config_sha256 });
    // The open of a FIFO would wait for a writer.
    modeld.folder.fifo("model.toml");
    refused(&modeld.status(), Reason::ConfigInvalid, None);
    refused(
        &ask_route(Route::Local, NO_FILE, &body),
        Reason::ConfigInvalid,
        None,
    );

    assert!(stub.stored().is_empty());
}

#[test]
fn the_first_of_two_faults_is_the_reason() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start(&plain_settings("http://192.0.2.1/v1", ""));
    let body = prompt("an advisory");
    let first = |bytes: &[u8]| raw_refusal(&modeld, bytes).reason;

    let mut long = vec![b'x'; MAX_HEADER];
    long.push(b'\n');
    assert_eq!(first(&long), Reason::LineTooLong);
    assert_eq!(
        first(b"{\"op\":\"stop\",\"route\":1}\n"),
        Reason::UnknownOperation
    );
    // Invalid settings and the hosted route.
    assert_eq!(
        first(&raw_call("hosted", NO_FILE, 1)),
        Reason::ConfigInvalid
    );
    // Mode off and another digest.
    modeld.write_settings("mode = 'off'");
    assert_eq!(first(&raw_call("local", NO_FILE, 1)), Reason::ModelOff);
    // The hosted route and another digest.
    let text = plain_settings(&stub.url("ok"), "");
    modeld.write_settings(&text);
    assert_eq!(first(&raw_call("hosted", NO_FILE, 1)), Reason::RouteOff);
    // Another digest and a body that is too large.
    let too_large = MAX_PROMPT as usize + 1;
    assert_eq!(
        first(&raw_call("local", NO_FILE, too_large)),
        Reason::ConfigChanged
    );
    // A body that is too large and has wrong fields.
    let mut bytes = raw_call("local", &sha256_hex(text.as_bytes()), too_large);
    bytes.resize(bytes.len() + too_large, b'x');
    assert_eq!(first(&bytes), Reason::BodyTooLarge);

    // A call that runs, with wrong fields, and with a model file that is not there.
    let missing = folder.path("no-model");
    let more = format!("model_path = '{}'", missing.display());
    let slow = plain_settings(&stub.url("slow"), "timeout_seconds = 900");
    modeld.write_settings(&slow);
    let running = start_call(&modeld, &body);
    stub.wait_stored(1);
    refused(
        &modeld.call(b"{}").response,
        Reason::RequestFieldsInvalid,
        None,
    );
    modeld.write_settings(&plain_settings(&stub.url("ok"), &more));
    refused(&modeld.call(&body).response, Reason::Busy, None);
    drop(stub);
    refused(&finish(running).response, Reason::BadResponse, None);
    // Without the call, the same request has the later reason.
    refused(
        &modeld.call(&body).response,
        Reason::ModelDigestMismatch,
        None,
    );
}

/// Sends a call and leaves its answer in the socket.
fn start_call(modeld: &Modeld, body: &[u8]) -> (UnixStream, Request) {
    let request = modeld.request(body);
    let mut stream = connect(&modeld.socket);
    model::wire::write_request(&mut stream, &request, body).expect("a whole call");
    (stream, request)
}

fn finish((mut stream, request): (UnixStream, Request)) -> Reply {
    read_reply(&mut stream, &request).expect("a response")
}

#[test]
fn settings_that_changed_since_the_status_refuse_the_call() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start(&plain_settings(&stub.url("ok"), ""));
    let Response::Status(status) = modeld.status() else {
        panic!("no status");
    };
    let body = prompt("an advisory");
    let request = call_request(Route::Local, &status.config_sha256, body.len() as u64);
    modeld.write_settings(&plain_settings(&stub.url("ok"), "timeout_seconds = 5"));
    refused(
        &ask(&modeld.socket, &request, &body).response,
        Reason::ConfigChanged,
        None,
    );
    assert!(stub.stored().is_empty());
}

#[test]
fn a_status_shows_the_settings() {
    let url = "http://127.0.0.1:9/v1";
    let modeld = Modeld::start(&plain_settings(url, "timeout_seconds = 7"));
    assert_eq!(
        local_status(modeld.status()),
        LocalStatus {
            url: url.to_string(),
            model: MODEL.to_string(),
            model_sha256: NO_FILE.to_string(),
            model_file: Some(ModelFile::NotChecked),
            max_output_tokens: MAX_TOKENS,
            timeout_seconds: 7,
            busy: false,
        }
    );
}

// --- The caller ------------------------------------------------------------------------------

#[test]
fn another_user_is_not_the_gateway() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let text = plain_settings(&stub.url("ok"), "");
    let own = own_user();
    let other = if own == "nobody" { "daemon" } else { "nobody" };
    let modeld = Modeld::start_in(Folder::new(), &text, other, |_| {});
    let body = prompt("an advisory");
    // Before the caller sends a byte, and after a whole call.
    let silent = read_rest(&mut connect(&modeld.socket));
    assert_eq!(
        silent,
        b"{\"ok\":false,\"error\":\"not_gateway\",\"detail\":null}\n"
    );
    refused(&modeld.call(&body).response, Reason::NotGateway, None);
    assert!(stub.stored().is_empty());

    let modeld = Modeld::start(&text);
    assert_eq!(called(&modeld.call(&body)).http_status, 200);
    assert_eq!(stub.stored().len(), 1);
}

#[test]
fn an_unknown_gateway_user_stops_the_start() {
    let folder = Folder::new();
    let socket = folder.path("s");
    let config = folder.path("model.toml");
    let output = modeld_command(&socket, &config, "seawall-no-such-user")
        .output()
        .expect("the program ends");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "seawall-modeld: the user seawall-no-such-user does not exist\n"
    );
    assert!(!socket.exists());
}

// --- The model file --------------------------------------------------------------------------

fn file_settings(url: &str, path: &std::path::Path, sha256: &str) -> String {
    let more = format!(
        "model_sha256 = '{sha256}'\nmodel_path = '{}'",
        path.display()
    );
    settings(url, &more)
}

#[test]
fn the_model_file_is_checked_again_after_a_change() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let url = stub.url("ok");
    let file = folder.file("model", "weights");
    let good = file_settings(&url, &file, &sha256_hex(b"weights"));
    let modeld = Modeld::start(&good);
    let body = prompt("an advisory");
    let matched = |reply: &Reply| assert_eq!(called(reply).model_file, ModelFile::Matched);
    let mismatch = |reply: &Reply| refused(&reply.response, Reason::ModelDigestMismatch, None);
    let busy = |reply: &Reply| refused(&reply.response, Reason::Busy, None);

    matched(&modeld.settled_call(&body));
    let status = local_status(modeld.status());
    assert_eq!(status.model_file, Some(ModelFile::Matched));
    assert_eq!(stub.stored().len(), 1);

    // Another file at the path.
    fs::rename(folder.file("new", "other weights"), &file).expect("replaced");
    busy(&modeld.call(&body));
    mismatch(&modeld.settled_call(&body));
    assert_eq!(local_status(modeld.status()).model_file, None);

    // Another digest in the settings.
    modeld.write_settings(&file_settings(&url, &file, &sha256_hex(b"other weights")));
    busy(&modeld.call(&body));
    matched(&modeld.settled_call(&body));
    assert_eq!(stub.stored().len(), 2);

    // Nothing to read, so no check runs.
    for path in [
        folder.path("missing"),
        folder.path("stub"),
        folder.fifo("fifo"),
    ] {
        modeld.write_settings(&file_settings(&url, &path, NO_FILE));
        mismatch(&modeld.call(&body));
        assert_eq!(local_status(modeld.status()).model_file, None);
    }
    assert_eq!(stub.stored().len(), 2);
}

/// The first request comes after a wait, so only a check from the start can have its result.
#[test]
fn the_model_file_is_checked_at_the_start() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let file = folder.file("model", "weights");
    let text = file_settings(&stub.url("ok"), &file, &sha256_hex(b"weights"));
    wait_old_file();
    let mut wait = Duration::from_millis(200);
    loop {
        let modeld = Modeld::start(&text);
        thread::sleep(wait);
        let reply = modeld.call(&prompt("an advisory"));
        if reply.response != Response::refused(Reason::Busy, None) {
            assert_eq!(called(&reply).model_file, ModelFile::Matched);
            break;
        }
        wait *= 2;
        assert!(wait < Duration::from_secs(20), "no check at the start");
    }
}

#[test]
fn a_running_check_makes_a_call_busy_and_answers_a_status() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let path = folder.path("model");
    let file = fs::File::create(&path).expect("a file");
    // 1 TiB that uses no disk. The hash of it takes minutes on any machine, so the check still runs
    // when the call and the status come.
    file.set_len(1 << 40).expect("a sparse file of 1 TiB");
    wait_old_file();
    let modeld = Modeld::start(&file_settings(&stub.url("ok"), &path, NO_FILE));
    refused(
        &modeld.call(&prompt("an advisory")).response,
        Reason::Busy,
        None,
    );
    let status = local_status(modeld.status());
    assert_eq!((status.model_file, status.busy), (None, false));
    assert!(stub.stored().is_empty());
}

// --- One call at a time ----------------------------------------------------------------------

#[test]
fn a_second_call_is_busy_until_the_first_one_ends() {
    let folder = Folder::new();
    let slow = Stub::start(&folder, "slow", TEST_ANSWER);
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start(&plain_settings(&slow.url("slow"), "timeout_seconds = 900"));
    let body = prompt("an advisory");
    let running = start_call(&modeld, &body);
    slow.wait_stored(1);

    modeld.write_settings(&plain_settings(&stub.url("ok"), ""));
    // A refused call leaves the route to the first one.
    for _ in 0..2 {
        refused(&modeld.call(&body).response, Reason::Busy, None);
        assert!(local_status(modeld.status()).busy);
    }

    // The end of the stand-in ends the call.
    drop(slow);
    refused(&finish(running).response, Reason::BadResponse, None);
    assert!(!local_status(modeld.status()).busy);
    assert_eq!(called(&modeld.call(&body)).http_status, 200);
    assert_eq!(stub.stored().len(), 1);
}

// --- The proxy, the key and the log ----------------------------------------------------------

#[test]
fn a_proxy_in_the_environment_is_not_used() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let proxy = TcpListener::bind("127.0.0.1:0").expect("a port");
    proxy.set_nonblocking(true).expect("no waiting");
    let address = format!("http://{}", proxy.local_addr().expect("an address"));
    let text = plain_settings(&stub.url("ok"), "timeout_seconds = 5");
    let modeld = Modeld::start_in(Folder::new(), &text, &own_user(), |command| {
        for name in ["http_proxy", "https_proxy", "all_proxy"] {
            command.env(name, &address);
            command.env(name.to_uppercase(), &address);
        }
        command.env_remove("no_proxy").env_remove("NO_PROXY");
    });
    let reply = modeld.call(&prompt("an advisory"));
    let connection = proxy.accept().map(drop).map_err(|error| error.kind());
    assert_eq!(connection, Err(ErrorKind::WouldBlock));
    assert_eq!(called(&reply).http_status, 200);
    assert_eq!(stub.stored().len(), 1);
}

/// A key that no scan of the repository finds, because the test makes it.
fn key() -> String {
    ["key", "marker", &std::process::id().to_string()].join("-")
}

#[test]
fn the_key_of_the_runtime() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let modeld = Modeld::start(&plain_settings(&stub.url("ok"), ""));
    let body = prompt("an advisory");
    called(&modeld.call(&body));
    assert!(stub.stored()[0].header("authorization").is_empty());

    let path = folder.path("key");
    let more = format!("api_key_file = '{}'", path.display());
    modeld.write_settings(&plain_settings(&stub.url("ok"), &more));
    let key = key();
    for (end, count) in [("", 2), ("\n", 3), ("\r\n", 4)] {
        fs::write(&path, format!("{key}{end}")).expect("a key file");
        called(&modeld.call(&body));
        let stored = stub.stored();
        assert_eq!(stored.len(), count);
        assert_eq!(
            stored[count - 1].header("authorization"),
            [format!("Bearer {key}")]
        );
    }

    let invalid = || {
        let detail = Some("local.api_key_file");
        refused(&modeld.call(&body).response, Reason::ConfigInvalid, detail);
        refused(&modeld.status(), Reason::ConfigInvalid, detail);
    };
    let long = "k".repeat(4097);
    for text in ["", "\n", "one\ntwo\n", "k\u{e9}y", long.as_str()] {
        fs::write(&path, text).expect("a key file");
        invalid();
    }
    fs::remove_file(&path).expect("removed");
    invalid();
    fs::create_dir(&path).expect("a folder");
    invalid();
    // In mode off, nobody needs the key.
    let text = plain_settings(&stub.url("ok"), &more).replace("'local'", "'off'");
    modeld.write_settings(&text);
    assert!(matches!(modeld.status(), Response::Off { .. }));
    assert_eq!(stub.stored().len(), 4);
}

#[test]
fn no_key_prompt_or_answer_in_the_log_or_a_header() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", "answer-marker");
    let key = key();
    let key_file = folder.file("key", &key);
    let more = format!("api_key_file = '{}'", key_file.display());
    // The start logs the invalid settings, so the log is not empty.
    let bad_file = folder.file("bad-key", format!("{key}\n{key}\n"));
    let bad = format!("api_key_file = '{}'", bad_file.display());
    let modeld = Modeld::start(&plain_settings(&stub.url("ok"), &bad));
    let body = prompt("prompt-marker");
    let mut headers = Vec::new();
    let mut reasons = Vec::new();
    let mut keep = |reply: Reply| {
        headers.extend_from_slice(&reply.header);
        reasons.push(match reply.response {
            Response::Refused(refused) => Some(refused.reason),
            _ => None,
        });
    };

    keep(modeld.call(&body));
    let closed = ClosedPort::new();
    let nobody = format!("http://127.0.0.1:{}/v1", closed.port());
    let not_http = RawServer::start("answer-marker answer-marker\r\n\r\n", End::Close);
    for url in [
        stub.url("ok"),
        stub.url("server_error"),
        stub.url("close"),
        stub.url("slow"),
        nobody,
        not_http.url(),
    ] {
        let more = format!("{more}\ntimeout_seconds = 1");
        modeld.write_settings(&plain_settings(&url, &more));
        keep(modeld.call(&body));
    }
    let wrong = br#"{"model":"prompt-marker","max_tokens":1}"#;
    keep(modeld.call(wrong));
    let digest = sha256_hex(&fs::read(&modeld.config).expect("the settings"));
    for (route, digest) in [(Route::Local, NO_FILE), (Route::Hosted, &digest)] {
        let request = call_request(route, digest, body.len() as u64);
        keep(ask(&modeld.socket, &request, &body));
    }

    // A call that runs makes the next one busy.
    let held = Stub::start(&folder, "held", "answer-marker");
    let slow = format!("{more}\ntimeout_seconds = 900");
    modeld.write_settings(&plain_settings(&held.url("slow"), &slow));
    let running = start_call(&modeld, &body);
    held.wait_stored(1);
    keep(modeld.call(&body));
    drop(held);
    keep(finish(running));
    let missing = folder.path("prompt-marker");
    let more = format!("{more}\nmodel_path = '{}'", missing.display());
    modeld.write_settings(&plain_settings(&stub.url("ok"), &more));
    keep(modeld.call(&body));
    modeld.write_settings("mode = 'off'");
    keep(modeld.call(&body));
    let own = own_user();
    let other = if own == "nobody" { "daemon" } else { "nobody" };
    let text = plain_settings(&stub.url("ok"), &bad);
    let stranger = Modeld::start_in(Folder::new(), &text, other, |_| {});
    keep(stranger.call(&body));

    let text = plain_settings(&stub.url("ok"), &more);
    modeld.write_settings(&text);
    let mut long = b"prompt-marker ".repeat(MAX_HEADER);
    long.push(b'\n');
    let too_large = b"prompt-marker ".repeat(MAX_PROMPT as usize / 14 + 1);
    let mut large = raw_call("local", &sha256_hex(text.as_bytes()), too_large.len());
    large.extend_from_slice(&too_large);
    for (bytes, reason) in [
        (b"prompt-marker\n".as_slice(), "malformed_request"),
        (b"{\"op\":\"prompt-marker\"}\n", "unknown_operation"),
        (&long, "line_too_long"),
        (&large, "body_too_large"),
    ] {
        let answer = send_raw(&modeld.socket, bytes);
        let shown = String::from_utf8_lossy(&answer).into_owned();
        assert!(shown.contains(&format!("\"{reason}\"")), "{shown}");
        headers.extend(answer);
    }

    assert_eq!(
        reasons,
        [
            Some(Reason::ConfigInvalid),
            None,
            None,
            Some(Reason::BadResponse),
            Some(Reason::Timeout),
            Some(Reason::Unreachable),
            Some(Reason::BadResponse),
            Some(Reason::RequestFieldsInvalid),
            Some(Reason::ConfigChanged),
            Some(Reason::RouteOff),
            Some(Reason::Busy),
            Some(Reason::BadResponse),
            Some(Reason::ModelDigestMismatch),
            Some(Reason::ModelOff),
            Some(Reason::NotGateway),
        ]
    );
    for log in [modeld.stderr(), stranger.stderr()] {
        assert!(log.contains("local.api_key_file"), "{log}");
        assert!(!log.contains("marker"), "{log}");
    }
    let headers = String::from_utf8(headers).expect("text");
    assert!(!headers.contains("marker"), "{headers}");
}

// --- Replies that the stand-in does not give -------------------------------------------------

#[test]
fn other_replies_of_a_runtime() {
    let modeld = Modeld::start("");
    let body = prompt("an advisory");
    let ask_server = |server: &RawServer| {
        modeld.write_settings(&plain_settings(&server.url(), "timeout_seconds = 30"));
        modeld.call(&body)
    };

    // A redirect to the same server comes back as it is.
    let target = "Location: /v1/chat/completions\r\nContent-Length: 2\r\n\r\nhi";
    let server = RawServer::start(format!("HTTP/1.1 307 Moved\r\n{target}"), End::Close);
    let reply = ask_server(&server);
    assert_eq!(called(&reply).http_status, 307);
    assert_eq!(reply.body, b"hi");
    assert_eq!(server.connections(), 1);

    let whole = vec![b'a'; MAX_ANSWER as usize];
    let mut bytes = format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX_ANSWER}\r\n\r\n").into_bytes();
    bytes.extend_from_slice(&whole);
    let reply = ask_server(&RawServer::start(bytes, End::Close));
    assert!(!called(&reply).truncated);
    assert!(reply.body == whole);

    for bad in [
        "This is not HTTP.\r\n\r\n",
        "HTTP/1.1 999 Odd\r\nContent-Length: 2\r\n\r\nhi",
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nno length\r\n",
        "HTTP/1.1 200 OK\r\nContent-",
    ] {
        let server = RawServer::start(bad, End::Close);
        refused(&ask_server(&server).response, Reason::BadResponse, None);
        assert_eq!(server.connections(), 1, "{bad}");
    }

    let stalled = RawServer::start(
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
        End::Hold,
    );
    modeld.write_settings(&plain_settings(&stalled.url(), "timeout_seconds = 1"));
    refused(&modeld.call(&body).response, Reason::Timeout, None);

    let closed = ClosedPort::new();
    let url = format!("http://127.0.0.1:{}/v1", closed.port());
    modeld.write_settings(&plain_settings(&url, ""));
    refused(&modeld.call(&body).response, Reason::Unreachable, None);
}

/// A reply that says where its body ends is whole or refused. Any other reply is refused, because
/// nobody can see whether it was cut.
#[test]
fn a_reply_shows_its_end() {
    let modeld = Modeld::start("");
    let body = prompt("an advisory");
    let ask_server = |reply: &str, end: End| {
        let server = RawServer::start(reply, end);
        modeld.write_settings(&plain_settings(&server.url(), "timeout_seconds = 30"));
        let answer = modeld.call(&body);
        assert_eq!(server.connections(), 1, "{reply}");
        answer
    };

    for (reply, status, text) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", 200, "hi"),
        ("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi", 200, "hi"),
        ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 200, ""),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n1\r\nh\r\n1\r\ni\r\n0\r\n\r\n",
            200,
            "hi",
        ),
        // These never have a body.
        ("HTTP/1.1 204 No Content\r\n\r\n", 204, ""),
        ("HTTP/1.1 304 Not Modified\r\n\r\n", 304, ""),
    ] {
        let answer = ask_server(reply, End::Close);
        let Response::Called(called) = &answer.response else {
            panic!("{reply}: {:?}", answer.response);
        };
        assert_eq!((called.http_status, called.truncated), (status, false));
        assert_eq!(answer.body, text.as_bytes(), "{reply}");
    }

    for cut in [
        // Neither a length nor chunks.
        "HTTP/1.1 200 OK\r\n\r\n{\"cut",
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 500 Error\r\n\r\ncut",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\ncut",
        "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\ncut",
        "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\ncut",
        // Chunks do not count in HTTP/1.0.
        "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
        // A length that is longer than the body, and chunks without the last one.
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nshort",
    ] {
        for end in [End::Close, End::Reset] {
            let answer = ask_server(cut, end);
            assert_eq!(
                answer.response,
                Response::refused(Reason::BadResponse, None),
                "{end:?}: {cut}"
            );
        }
    }
}

// --- The limits of a connection --------------------------------------------------------------

/// The service in this process, with other limits than the program.
struct InProcess {
    socket: PathBuf,
    config: PathBuf,
    _folder: Folder,
}

impl InProcess {
    fn start(text: &str, limits: Limits) -> Self {
        let folder = Folder::new();
        let socket = folder.path("s");
        let config = folder.file("model.toml", text);
        let listener = modeld::bind(&socket).expect("a socket");
        let service = Service::new(config.clone(), Uid::current().as_raw(), limits);
        // The thread ends with the process of the tests.
        thread::spawn(move || modeld::serve(&listener, &service));
        InProcess {
            socket,
            config,
            _folder: folder,
        }
    }

    fn call(&self, body: &[u8]) -> Request {
        let config = fs::read(&self.config).expect("the settings");
        call_request(Route::Local, &sha256_hex(&config), body.len() as u64)
    }
}

#[test]
fn a_request_has_one_deadline() {
    let limit = Duration::from_millis(500);
    let limits = Limits {
        request_time: limit,
        ..LIMITS
    };
    let service = InProcess::start(&plain_settings("http://127.0.0.1:9/v1", ""), limits);

    // One byte at a time, each well inside the limit.
    let start = Instant::now();
    let mut stream = connect(&service.socket);
    let mut drip = stream.try_clone().expect("the same socket");
    let writer = thread::spawn(move || {
        for _ in 0..MAX_HEADER {
            if drip.write_all(b" ").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("the service took the whole drip");
    });
    assert!(read_rest(&mut stream).is_empty());
    assert!(start.elapsed() >= limit - Duration::from_millis(50));
    writer.join().expect("the drip ends");

    // Half a body, and nothing more.
    let body = prompt("an advisory");
    let digest = sha256_hex(&fs::read(&service.config).expect("the settings"));
    let mut stream = connect(&service.socket);
    let mut bytes = raw_call("local", &digest, body.len());
    bytes.extend_from_slice(&body[..body.len() / 2]);
    stream.write_all(&bytes).expect("half a call");
    assert!(read_rest(&mut stream).is_empty());
}

#[test]
fn a_caller_that_does_not_read_loses_its_connection() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let limits = Limits {
        connections: 1,
        response_time: Duration::from_millis(500),
        ..LIMITS
    };
    let service = InProcess::start(&plain_settings(&stub.url("huge"), ""), limits);
    let body = prompt("an advisory");
    let mut stream = connect(&service.socket);
    model::wire::write_request(&mut stream, &service.call(&body), &body).expect("a call");
    stub.wait_stored(1);
    // The one place is free again after the limit.
    wait_for("free place", || {
        try_ask(&service.socket, &Request::Status, b"")
    });
    let rest = read_rest(&mut stream);
    assert!((rest.len() as u64) < MAX_ANSWER, "{} bytes", rest.len());
}

/// Each step of this caller frees some room in the socket, so a timeout for one write would start
/// again at each step.
#[test]
fn a_caller_that_reads_slowly_loses_its_connection() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let limit = Duration::from_millis(500);
    let limits = Limits {
        response_time: limit,
        ..LIMITS
    };
    let service = InProcess::start(&plain_settings(&stub.url("huge"), ""), limits);
    let body = prompt("an advisory");
    let mut stream = connect(&service.socket);
    model::wire::write_request(&mut stream, &service.call(&body), &body).expect("a call");
    // The first byte shows that the time of the response runs.
    let mut part = vec![0; 64 * 1024];
    stream.read_exact(&mut part[..1]).expect("a response");
    let mut length = 1;
    loop {
        thread::sleep(limit * 4 / 5);
        match stream.read(&mut part) {
            Ok(0) => break,
            Ok(n) => length += n as u64,
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{error}");
                break;
            }
        }
    }
    assert!(length < MAX_ANSWER, "{length} bytes");
}

#[test]
fn a_caller_that_does_not_read_leaves_the_route_free() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let service = InProcess::start(&plain_settings(&stub.url("huge"), ""), LIMITS);
    let body = prompt("an advisory");
    let request = service.call(&body);
    let mut silent = connect(&service.socket);
    model::wire::write_request(&mut silent, &request, &body).expect("a call");
    stub.wait_stored(1);
    let reply = wait_for("free route", || {
        let reply = ask(&service.socket, &request, &body);
        (reply.response != Response::refused(Reason::Busy, None)).then_some(reply)
    });
    assert_eq!(called(&reply).http_status, 200);
    // The first answer still waits, whole.
    let reply = read_reply(&mut silent, &request).expect("a response");
    assert_eq!(called(&reply).body_bytes, MAX_ANSWER);
}

#[test]
fn a_fifth_connection_is_closed() {
    let modeld = Modeld::start("");
    let mut open: Vec<_> = (0..4).map(|_| connect(&modeld.socket)).collect();
    assert!(read_rest(&mut connect(&modeld.socket)).is_empty());
    assert!(try_ask(&modeld.socket, &Request::Status, b"").is_none());
    open.pop();
    wait_for("free place", || {
        try_ask(&modeld.socket, &Request::Status, b"")
    });
}

#[test]
fn a_message_that_is_cut_short_is_malformed() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let text = plain_settings(&stub.url("ok"), "");
    let modeld = Modeld::start(&text);
    let body = prompt("an advisory");
    let mut cut_body = raw_call("local", &sha256_hex(text.as_bytes()), body.len() + 1);
    cut_body.extend_from_slice(&body);
    for bytes in [br#"{"op":"status"}"#.as_slice(), &cut_body] {
        let refusal = raw_refusal(&modeld, bytes);
        assert_eq!(
            (refusal.reason, refusal.detail),
            (Reason::MalformedRequest, None)
        );
    }
    assert!(send_raw(&modeld.socket, b"").is_empty());
    drop(connect(&modeld.socket));
    assert!(stub.stored().is_empty());
    assert_eq!(called(&modeld.call(&body)).http_status, 200);
}

// --- The socket at the start -----------------------------------------------------------------

#[test]
fn the_socket_at_the_start() {
    let mut modeld = Modeld::start("");
    let mode = |path| fs::metadata(path).expect("a socket").permissions().mode() & 0o777;
    assert_eq!(mode(&modeld.socket), 0o666);

    // A second service on the socket.
    let start = |modeld: &Modeld, socket: &std::path::Path| {
        let mut command = modeld_command(socket, &modeld.config, &own_user());
        Program(command.stderr(Stdio::piped()).spawn().expect("a start"))
    };
    let mut second = start(&modeld, &modeld.socket);
    assert_eq!(second.exit().code(), Some(1));
    assert!(matches!(modeld.status(), Response::Off { .. }));

    // A killed service leaves its socket. The mode tells the new socket from the old one.
    modeld.program.kill();
    fs::set_permissions(&modeld.socket, fs::Permissions::from_mode(0o600)).expect("a mode");
    let _third = start(&modeld, &modeld.socket);
    wait_socket(&modeld.socket);
    assert!(matches!(modeld.status(), Response::Off { .. }));

    let file = modeld.folder.file("file", "text");
    let mut fourth = start(&modeld, &file);
    assert_eq!(fourth.exit().code(), Some(1));
    assert_eq!(fs::read(&file).expect("the file"), b"text");
}

/// macOS refuses a connect to a full backlog, so only Linux can show it.
#[cfg(target_os = "linux")]
#[test]
fn a_socket_with_a_full_backlog_is_in_use() {
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr};

    let folder = Folder::new();
    let socket = folder.path("s");
    let listener = UnixListener::bind(&socket).expect("a socket");
    let shortest = nix::sys::socket::Backlog::new(1).expect("a backlog");
    nix::sys::socket::listen(&listener, shortest).expect("a short backlog");
    let address = UnixAddr::new(&socket).expect("an address");
    let mut open = Vec::new();
    loop {
        // The kernel answers a connect that does not block at once, also when the backlog is full.
        let (kind, flags) = (SockType::Stream, SockFlag::SOCK_NONBLOCK);
        let client = nix::sys::socket::socket(AddressFamily::Unix, kind, flags, None);
        let client = client.expect("a socket");
        match nix::sys::socket::connect(client.as_raw_fd(), &address) {
            Ok(()) => open.push(client),
            Err(Errno::EAGAIN) => break,
            Err(error) => panic!("filling the backlog: {error}"),
        }
        assert!(open.len() < 100, "the backlog does not fill");
    }
    let output = modeld_command(&socket, &folder.path("model.toml"), &own_user())
        .output()
        .expect("the program ends");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "seawall-modeld: the socket {} is in use\n",
            socket.display()
        )
    );
    assert!(socket.exists());
}

// --- The stand-in ----------------------------------------------------------------------------

#[test]
fn the_stand_in_stores_every_request() {
    let folder = Folder::new();
    let stub = Stub::start(&folder, "stub", TEST_ANSWER);
    let send = |request: &str| {
        let mut stream = TcpStream::connect(("127.0.0.1", stub.port)).expect("a connection");
        stream.write_all(request.as_bytes()).expect("a request");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("a reply");
        reply.lines().next().expect("a status line").to_string()
    };
    let requests = [
        ("GET /ok/v1/chat/completions HTTP/1.1\r\n\r\n", ""),
        (
            "POST /ok/v1/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n",
            "hi",
        ),
    ];
    for (head, body) in requests {
        assert_eq!(send(&format!("{head}{body}")), "HTTP/1.1 404 Not Found");
    }
    let stored = stub.stored();
    assert_eq!(stored.len(), 2);
    for ((head, body), stored) in requests.iter().zip(&stored) {
        assert_eq!(stored.head, *head);
        assert_eq!(stored.body, body.as_bytes());
    }
    for name in ["000001.head", "000001.body", "000002.head", "000002.body"] {
        assert!(folder.path("stub").join(name).is_file(), "{name}");
    }

    let answer = folder.path("stub.answer");
    let output = stub_command(&answer, &folder.path("stub"))
        .output()
        .expect("the program ends");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}
