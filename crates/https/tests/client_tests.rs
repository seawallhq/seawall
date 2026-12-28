//! The client against a local HTTPS server. The addresses of the server come from the test hook
//! `Checked::for_tests`, so the file needs the feature `test-ranges`.
#![cfg(feature = "test-ranges")]

use std::net::IpAddr;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use https::{Checked, Client, HttpsError, Limits};

#[path = "../../fetch/tests/support/server.rs"]
mod server;
use server::{
    Reply, Server, chunked, cut_chunked, ok, redirect, status, with_length, without_length,
};

const HOST: &str = "host.example";
const LIMITS: Limits = Limits {
    bytes: 1000,
    time: Duration::from_secs(20),
};

fn local(host: &str) -> Checked {
    Checked::for_tests(host, [IpAddr::from([127, 0, 0, 1])])
}

fn url(server: &Server, host: &str, path: &str) -> String {
    format!("https://{host}:{}{path}", server.port())
}

fn get(server: &Server, limits: Limits, path: &str) -> Result<Vec<u8>, HttpsError> {
    Client::new(&server.roots(), limits).get(&url(server, HOST, path), &local(HOST))
}

fn is_failed(result: Result<Vec<u8>, HttpsError>) -> bool {
    matches!(result, Err(HttpsError::Failed(_)))
}

#[test]
fn a_host_without_a_checked_address_gets_no_request() {
    let server = Server::with_name("127.0.0.1", [("/", ok(b"body"))]);
    let client = Client::new(&server.roots(), LIMITS);
    for (host, checked) in [
        ("other.example", local(HOST)),
        ("host.example.other", local(HOST)),
        ("127.0.0.1", local(HOST)),
        ("[::1]", local(HOST)),
        // An IP address is no checked name, also when a caller claims so.
        ("127.0.0.1", local("127.0.0.1")),
        (HOST, Checked::for_tests(HOST, [])),
    ] {
        let result = client.get(&url(&server, host, "/"), &checked);
        assert_eq!(result, Err(HttpsError::NoAddress), "{host}");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_redirect_is_a_status_and_is_not_followed() {
    let server = Server::with_name(HOST, [("/target", ok(b"body"))]);
    server.set("/", redirect(&url(&server, HOST, "/target")));
    assert_eq!(get(&server, LIMITS, "/"), Err(HttpsError::Status(302)));
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET / "), "{requests:?}");
}

#[test]
fn only_status_200_is_a_success() {
    let server = Server::with_name(
        HOST,
        [
            ("/none", status("204 No Content")),
            ("/fails", status("503 Service Unavailable")),
        ],
    );
    for (path, code) in [("/none", 204), ("/fails", 503), ("/unknown", 404)] {
        assert_eq!(get(&server, LIMITS, path), Err(HttpsError::Status(code)));
    }
}

#[test]
fn a_good_answer_gives_its_bytes() {
    let full = [b'x'; 1000];
    let server = Server::with_name(
        HOST,
        [
            ("/length", ok(b"body")),
            ("/chunks", chunked(b"body")),
            ("/full", ok(&full)),
            ("/full-chunks", chunked(&full)),
        ],
    );
    for path in ["/length", "/chunks"] {
        assert_eq!(get(&server, LIMITS, path).unwrap(), b"body", "{path}");
    }
    for path in ["/full", "/full-chunks"] {
        assert_eq!(get(&server, LIMITS, path).unwrap(), full, "{path}");
    }
    let client = Client::new(&server.roots(), LIMITS);
    let upper = url(&server, "HOST.example", "/length");
    assert_eq!(client.get(&upper, &local(HOST)).unwrap(), b"body");
}

/// Runs the test above in a process whose environment names a proxy on a closed port.
#[test]
fn a_proxy_of_the_environment_changes_nothing() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_good_answer_gives_its_bytes"])
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains("1 passed"), "{stdout}");
}

#[test]
fn a_body_over_the_limit_is_too_large() {
    let long = [b'x'; 1001];
    let server = Server::with_name(
        HOST,
        [
            ("/length", ok(&long)),
            // The length alone is enough.
            ("/claim", with_length(1001, b"")),
            ("/chunks", chunked(&long)),
        ],
    );
    for path in ["/length", "/claim", "/chunks"] {
        assert_eq!(
            get(&server, LIMITS, path),
            Err(HttpsError::TooLarge),
            "{path}"
        );
        let (result, _) = session(&server, LIMITS, path);
        assert_eq!(result, Err(HttpsError::TooLarge), "{path}");
    }
}

#[test]
fn an_answer_whose_cut_would_not_show_fails() {
    let old = b"HTTP/1.0 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
    let other = b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\n\r\nbody";
    let server = Server::with_name(
        HOST,
        [
            ("/end", without_length(b"body")),
            ("/empty", without_length(b"")),
            ("/long", without_length(&[b'x'; 1001])),
            ("/old", Reply::Send(old.to_vec())),
            ("/other", Reply::Send(other.to_vec())),
        ],
    );
    for path in ["/end", "/empty", "/long", "/old", "/other"] {
        let result = get(&server, LIMITS, path);
        let Err(HttpsError::Failed(why)) = result else {
            panic!("{path}: {result:?}");
        };
        assert!(why.contains("neither a content length nor chunks"), "{why}");
    }
}

#[test]
fn a_server_that_stalls_is_a_timeout() {
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nbody".to_vec();
    let server = Server::with_name(
        HOST,
        [
            ("/head", Reply::Stall(Vec::new())),
            ("/body", Reply::Stall(head)),
        ],
    );
    let limits = Limits {
        time: Duration::from_millis(500),
        ..LIMITS
    };
    for path in ["/head", "/body"] {
        let start = Instant::now();
        assert_eq!(
            get(&server, limits, path),
            Err(HttpsError::Timeout),
            "{path}"
        );
        // The session is made with other limits, so the time is the one of the request.
        let (result, _) = session(&server, limits, path);
        assert_eq!(result, Err(HttpsError::Timeout), "{path}");
        assert!(start.elapsed() < Duration::from_secs(10), "{path}");
    }
}

#[test]
fn an_abort_ends_a_request() {
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nbody".to_vec();
    for stalled in [Vec::new(), head] {
        let server = Server::with_name(HOST, [("/", Reply::Stall(stalled))]);
        let client = Client::new(&server.roots(), LIMITS);
        let request = client.request(&url(&server, HOST, "/"), &local(HOST), LIMITS);
        let aborter = request.aborter();
        let sent = thread::spawn(move || request.send());
        server.wait_for_requests(1);
        drop(aborter);
        // Without the abort, the end is a timeout.
        assert!(is_failed(sent.join().unwrap()));
        server.wait_until_closed();
    }
}

#[test]
fn a_request_that_was_aborted_before_its_start_sends_nothing() {
    let server = Server::with_name(HOST, [("/", ok(b"body"))]);
    let client = Client::new(&server.roots(), LIMITS);
    let request = client.request(&url(&server, HOST, "/"), &local(HOST), LIMITS);
    drop(request.aborter());
    assert!(is_failed(request.send()));
    assert!(server.requests().is_empty());
}

#[test]
fn a_cut_body_plain_http_and_an_unknown_authority_fail() {
    let server = Server::with_name(
        HOST,
        [
            ("/length", with_length(100, b"body")),
            ("/chunks", cut_chunked(b"body")),
            ("/", ok(b"body")),
        ],
    );
    assert!(is_failed(get(&server, LIMITS, "/length")));
    assert!(is_failed(get(&server, LIMITS, "/chunks")));
    for path in ["/length", "/chunks"] {
        let (result, _) = session(&server, LIMITS, path);
        assert!(matches!(result, Err(HttpsError::Failed(_))), "{result:?}");
    }

    let requests = server.requests().len();
    let plain = url(&server, HOST, "/").replace("https:", "http:");
    let client = Client::new(&server.roots(), LIMITS);
    assert!(is_failed(client.get(&plain, &local(HOST))));

    let other = Server::with_name(HOST, []);
    let client = Client::new(&other.roots(), LIMITS);
    assert!(is_failed(
        client.get(&url(&server, HOST, "/"), &local(HOST))
    ));
    // The certificate is for another name.
    let client = Client::new(&server.roots(), LIMITS);
    let wrong = url(&server, "other.example", "/");
    assert!(is_failed(client.get(&wrong, &local("other.example"))));
    assert_eq!(server.requests().len(), requests);
}

/// Downloads `path` in a session of its own.
fn session(server: &Server, limits: Limits, path: &str) -> (Result<u64, HttpsError>, Vec<u8>) {
    let session = Client::new(&server.roots(), LIMITS).session(&local(HOST));
    let mut out = Vec::new();
    let result = session.get(&url(server, HOST, path), limits, &mut out);
    (result, out)
}

#[test]
fn a_session_follows_one_redirect_on_its_host_only() {
    let server = Server::with_name(HOST, [("/target", ok(b"body"))]);
    // It has the same address, so only the name keeps the request away.
    let other = url(&server, "other.example", "/target");
    for (path, to) in [
        ("/same", "/target".to_string()),
        ("/two", "/same".to_string()),
        ("/other", other),
        (
            "/plain",
            url(&server, HOST, "/target").replace("https:", "http:"),
        ),
    ] {
        server.set(path, redirect(&to));
    }
    let (same, body) = session(&server, LIMITS, "/same");
    assert_eq!((same, &body[..]), (Ok(4), &b"body"[..]));
    let before = server.requests().len();
    let (two, _) = session(&server, LIMITS, "/two");
    assert_eq!(two, Err(HttpsError::Status(302)));
    let (other, _) = session(&server, LIMITS, "/other");
    assert_eq!(other, Err(HttpsError::NoAddress));
    let (plain, _) = session(&server, LIMITS, "/plain");
    assert!(matches!(plain, Err(HttpsError::Failed(_))), "{plain:?}");
    let requests = server.requests().split_off(before);
    let paths: Vec<_> = requests.iter().map(|head| head.split(' ').nth(1)).collect();
    let expected = ["/two", "/same", "/other", "/plain"];
    assert_eq!(paths, expected.map(Some));
}
