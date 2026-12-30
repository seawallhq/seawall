//! The server on a real socket: the checks of each route, the form of a request, and the places.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nix::unistd::Uid;
use serde_json::{Value, json};

use crate::follow::Paths;
use crate::list_tests::scope_text;
use crate::page::{File, Page};
use crate::page_list;
use crate::request::Method;
use crate::server::{Action, PageServer, Route, Settings, routes};
use crate::support::TempDir;

const PLACES: usize = 16;
/// Every other request must be answered in this time, whatever some clients do.
const SOON: Duration = Duration::from_secs(5);

/// The files of `tests/page/`, read as the build script reads a page.
fn test_page() -> Page {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/page");
    let files = page_list::read(&folder).unwrap().unwrap();
    Page::new(
        files
            .into_iter()
            .map(|file| File {
                name: file.name.leak(),
                content_type: file.content_type,
                bytes: file.bytes.leak(),
            })
            .collect(),
    )
}

struct Running {
    server: Arc<PageServer>,
    /// `127.0.0.1:<port>`.
    name: String,
    told: Arc<AtomicUsize>,
}

/// Starts a server that lives until the test program ends. There is no scope file, so the list says
/// that, and nothing in it changes later.
fn start(page: &Page, read: Duration, write: Duration) -> Running {
    let nothing = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/no-such-folder");
    start_in(&nothing, page, read, write)
}

/// The same with the files of this folder.
fn start_in(folder: &Path, page: &Page, read: Duration, write: Duration) -> Running {
    let settings = Settings {
        uid: Uid::effective().as_raw(),
        read,
        write,
        close: Duration::from_secs(1),
        wait: Duration::from_secs(50),
        detail: Duration::from_secs(50),
    };
    let paths = Paths {
        record: folder.join("record"),
        scope: folder.join("scope.toml"),
        socket: folder.join("socket"),
    };
    let server = Arc::new(PageServer::start_with(page, settings, paths).unwrap());
    let address = server.new_address();
    let name = address
        .strip_prefix("http://")
        .and_then(|a| a.split_once("/#code="))
        .unwrap()
        .0
        .to_string();
    let told = Arc::new(AtomicUsize::new(0));
    let (running, count) = (Arc::clone(&server), Arc::clone(&told));
    thread::spawn(move || {
        running.run(move || {
            count.fetch_add(1, Ordering::SeqCst);
        });
    });
    Running { server, name, told }
}

fn patient(page: &Page) -> Running {
    start(page, Duration::from_secs(60), Duration::from_secs(60))
}

#[derive(Debug)]
struct Answer {
    status: u16,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn field(&self, name: &str) -> Option<&str> {
        let field = self.fields.iter().find(|(n, _)| n == name)?;
        Some(&field.1)
    }
}

impl Running {
    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(&self.name).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        stream
    }

    fn new_code(&self) -> String {
        let address = self.server.new_address();
        address.split_once("/#code=").unwrap().1.to_string()
    }

    fn new_key(&self) -> String {
        let code = self.new_code();
        let answer = self.send(&self.right(Method::Post, "/api/session", &code, ""));
        assert_eq!(answer.status, 200);
        answer.json()["key"].as_str().unwrap().to_string()
    }

    /// The request that the page itself sends for a route.
    fn right(&self, method: Method, path: &str, code: &str, key: &str) -> Request {
        let mut request = Request {
            method: if method == Method::Post {
                "POST"
            } else {
                "GET"
            },
            path: path.to_string(),
            fields: vec![
                ("Host", self.name.clone()),
                ("Sec-Fetch-Site", "same-origin".to_string()),
            ],
            body: String::new(),
        };
        if path == "/api/session" && method == Method::Post {
            request.body = json!({"code": code}).to_string();
        } else if path.starts_with("/api/") {
            request
                .fields
                .push(("Authorization", format!("Bearer {key}")));
        }
        if method == Method::Post {
            request
                .fields
                .push(("Origin", format!("http://{}", self.name)));
            request
                .fields
                .push(("Content-Length", request.body.len().to_string()));
        }
        request
    }

    fn send(&self, request: &Request) -> Answer {
        let answer = self.send_text(&request.text());
        answer.unwrap_or_else(|| panic!("no answer to {request:?}"))
    }

    fn send_text(&self, text: &str) -> Option<Answer> {
        let mut stream = self.connect();
        stream.write_all(text.as_bytes()).unwrap();
        read_answer(&mut stream)
    }

    /// The page is there for its owner, in a time that shows that nobody holds the server.
    fn assert_works(&self, after: &str) {
        let from = Instant::now();
        let answer = self.send(&self.right(Method::Get, "/", "", ""));
        assert_eq!(answer.status, 200, "after {after}");
        assert!(from.elapsed() < SOON, "after {after}: {:?}", from.elapsed());
    }
}

/// Reads until the server closes. `None` when it sent nothing.
fn read_answer(stream: &mut TcpStream) -> Option<Answer> {
    let mut bytes = Vec::new();
    // A connection that is refused before it has a place can end with a reset.
    let _ = stream.read_to_end(&mut bytes);
    if bytes.is_empty() {
        return None;
    }
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap();
    Some(Answer {
        status: status.parse().unwrap(),
        fields: lines
            .map(|line| line.split_once(": ").unwrap())
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
            .collect(),
        body: bytes[end + 4..].to_vec(),
    })
}

#[derive(Clone, Debug)]
struct Request {
    method: &'static str,
    path: String,
    fields: Vec<(&'static str, String)>,
    body: String,
}

impl Request {
    /// The same request with these values for a field, in place of the ones that it had.
    fn with(&self, name: &'static str, values: &[&str]) -> Request {
        let mut request = self.clone();
        request.fields.retain(|(n, _)| *n != name);
        for value in values {
            request.fields.push((name, value.to_string()));
        }
        request
    }

    fn with_body(&self, body: &str) -> Request {
        let mut request = self.with("Content-Length", &[&body.len().to_string()]);
        request.body = body.to_string();
        request
    }

    fn text(&self) -> String {
        let mut text = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        for (name, value) in &self.fields {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        text + "\r\n" + &self.body
    }
}

/// The headers of every answer, whatever it says.
fn assert_headers(answer: &Answer) {
    let policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; \
                  img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
                  frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types seawall";
    let length = answer.body.len().to_string();
    for (name, value) in [
        ("content-security-policy", policy),
        ("x-content-type-options", "nosniff"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("content-length", &length),
        ("connection", "close"),
    ] {
        assert_eq!(answer.field(name), Some(value), "{name}: {answer:?}");
    }
    for (name, _) in &answer.fields {
        let refused =
            name.starts_with("access-control") || name == "set-cookie" || name == "server";
        assert!(!refused, "{name}");
    }
}

fn assert_refused(running: &Running, request: &Request, why: &str) {
    let answer = running.send(request);
    assert_eq!(answer.status, 403, "{why}: {request:?}");
    assert!(answer.body.is_empty(), "{why}: {answer:?}");
    assert_eq!(answer.field("content-type"), None, "{why}");
    assert_headers(&answer);
}

/// A route that somebody adds later skips a check. The table is made from the list of the routes.
#[test]
fn every_route_makes_every_check() {
    let page = test_page();
    // One server that the program knows, and no record.
    let folder = TempDir::new();
    fs::write(folder.0.join("scope.toml"), scope_text(&["web-01"])).unwrap();
    let limit = Duration::from_secs(60);
    let running = start_in(&folder.0, &page, limit, limit);
    let own = running.name.as_str();
    let port = own.split_once(':').unwrap().1;
    let first_key = running.new_key();
    let state = running.right(Method::Get, "/api/state", "", &first_key);
    let from = Instant::now();
    while running.send(&state).json()["names"] != json!(["web-01"]) {
        assert!(from.elapsed() < limit, "the scope file is read");
        thread::sleep(Duration::from_millis(5));
    }
    let ended_key = running.new_key();
    let mut routes = routes(&page);
    assert_eq!(routes.len(), 7 + 4);
    for route in &mut routes {
        if matches!(route.action, Action::Server) {
            route.path += "web-01";
        }
        if matches!(route.action, Action::Fix) {
            route.path += "p0123456789abcdef";
        }
    }
    routes.push(Route {
        method: Method::Get,
        path: "/api/server/web-01?check=ssh-password-login".to_string(),
        action: Action::Server,
    });
    // The page sends this one by itself. A version that nobody knows gets the whole list at once.
    routes.push(Route {
        method: Method::Get,
        path: "/api/state?since=other-1".to_string(),
        action: Action::State,
    });
    routes.push(Route {
        method: Method::Get,
        path: "/api/record?before=0000000000000101".to_string(),
        action: Action::Record,
    });

    for Route {
        method,
        path,
        action,
    } in &routes
    {
        // The session route gets a good code, and every other one a good key, so that only the
        // changed part can be the reason of a refusal.
        let (code, key) = match action {
            Action::Session => (running.new_code(), String::new()),
            _ => (String::new(), running.new_key()),
        };
        let right = running.right(*method, path, &code, &key);

        for hosts in [
            &[][..],
            &[own, own],
            &[own, "rebind.example"],
            &["rebind.example"],
            &[&format!("rebind.example:{port}")],
            &[&format!("localhost:{port}")],
            &["127.0.0.1"],
            &["127.0.0.1:1"],
            &[&format!("{own}.")],
        ] {
            assert_refused(&running, &right.with("Host", hosts), "Host");
        }
        let origin = format!("http://{own}");
        for origins in [
            &["http://rebind.example"][..],
            &["null"],
            &[""],
            &["http://127.0.0.1:1"],
            &[&format!("https://{own}")],
            &[own],
            &[&origin, &origin],
            &[&origin, "null"],
        ] {
            assert_refused(&running, &right.with("Origin", origins), "Origin");
        }
        if *method == Method::Post {
            assert_refused(&running, &right.with("Origin", &[]), "no Origin");
        }
        for sites in [
            &["cross-site"][..],
            &["same-site"],
            &[""],
            &["same-origin", "same-origin"],
        ] {
            assert_refused(&running, &right.with("Sec-Fetch-Site", sites), "site");
        }
        let typed = right.with("Sec-Fetch-Site", &["none"]);
        if path == "/" {
            assert_eq!(running.send(&typed).status, 200);
        } else {
            assert_refused(&running, &typed, "none");
        }

        if matches!(action, Action::Session) {
            for body in [
                "",
                "{}",
                "{",
                "[]",
                r#"{"code":5}"#,
                r#"{"code":""}"#,
                &json!({"code": "0".repeat(32)}).to_string(),
                &format!("{}x", right.body),
                &json!(code).to_string(),
            ] {
                assert_refused(&running, &right.with_body(body), body);
            }
        } else if path.starts_with("/api/") {
            for keys in [
                &[][..],
                &[""],
                &["Bearer "],
                &[&key],
                &[&format!("Basic {key}")],
                &[&format!("Bearer {}", "0".repeat(64))],
                &[&format!("Bearer {ended_key}")],
                &[&format!("Bearer {key}"), &format!("Bearer {key}")],
            ] {
                assert_refused(&running, &right.with("Authorization", keys), "key");
            }
        }

        // No refusal used up the code or the session.
        let before = running.server.last_action();
        let answer = running.send(&right);
        assert_headers(&answer);
        match action {
            Action::File(file) => {
                assert_eq!((answer.status, &answer.body[..]), (200, file.bytes));
                assert_eq!(answer.field("content-type"), Some(file.content_type));
            }
            Action::Session => {
                assert_eq!(answer.status, 200);
                assert_eq!(running.told.load(Ordering::SeqCst), 0);
                assert_refused(&running, &right, "a second use");
                // The program tells it after the answer.
                let from = Instant::now();
                while running.told.load(Ordering::SeqCst) == 0 && from.elapsed() < SOON {
                    thread::sleep(Duration::from_millis(5));
                }
                assert_eq!(running.told.load(Ordering::SeqCst), 1);
                let key = answer.json()["key"].as_str().unwrap().to_string();
                let state = running.right(Method::Get, "/api/state", "", &key);
                assert_refused(&running, &state, "a session whose code was used twice");
            }
            Action::State => {
                assert_eq!(answer.status, 200);
                let id = Command::new("id").arg("-un").output().unwrap();
                let state = answer.json();
                assert_eq!(state["user"], String::from_utf8(id.stdout).unwrap().trim());
                let role = &state["role"];
                let known = [json!("operator"), json!("approver"), Value::Null];
                assert!(
                    known.contains(role) && state.get("role").is_some(),
                    "{state}"
                );
                assert_eq!(
                    (&state["names"], &state["servers"]),
                    (&json!(["web-01"]), &json!([]))
                );
                assert!(
                    state["version"].is_string() && state["trouble"].is_object(),
                    "{state}"
                );
            }
            Action::Server | Action::Fix => {
                assert_eq!(answer.status, 200);
                assert!(answer.json()["trouble"].is_object());
                assert_eq!(running.server.last_action(), before, "it is an action");
            }
            Action::Record => {
                assert_eq!(answer.status, 200);
                assert_eq!(answer.json()["trouble"]["kind"], "unreadable");
                assert_eq!(running.server.last_action(), before, "it is an action");
            }
            Action::CheckRecord => {
                assert_eq!((answer.status, answer.body.len()), (204, 0));
                assert_ne!(running.server.last_action(), before, "it is no action");
            }
            Action::End => {
                assert_eq!(answer.status, 204);
                assert_refused(&running, &right, "a second end");
            }
        }
    }

    // What is no route.
    let key = running.new_key();
    for (method, path, key, status) in [
        (Method::Get, "/api/fix/approve", "", 403),
        (Method::Post, "/api/fix/approve", &key[..], 405),
        (Method::Post, "/api/fix/p0123456789abcdef", &key, 405),
        (Method::Get, "/api/fix/p0123456789abcdef/approve", &key, 404),
        (
            Method::Post,
            "/api/fix/p0123456789abcdef/approve",
            &key,
            404,
        ),
        (Method::Get, "/api/fix/", &key, 404),
        (Method::Get, "/api/fix/0123", &key, 404),
        (Method::Get, "/api/fix/p01?approve=1", &key, 404),
        (Method::Get, "/api/session", "", 403),
        (Method::Post, "/api/state", &key, 405),
        (Method::Get, "/api/state?", &key, 404),
        (Method::Get, "/api/state?since=", &key, 404),
        (Method::Get, "/api/state?since=a&since=b", &key, 404),
        (Method::Get, "/api/state?other=a", &key, 404),
        (Method::Post, "/api/end?since=a", &key, 404),
        (Method::Get, "/api/server/web-02", &key, 404),
        (Method::Get, "/api/server/", &key, 404),
        (Method::Get, "/api/server/Web-01", &key, 404),
        (Method::Get, "/api/server/web-01/", &key, 404),
        (Method::Get, "/api/server/%2e%2e", &key, 404),
        (Method::Get, "/api/server/web-01?check=", &key, 404),
        (Method::Get, "/api/server/web-01?check=a&check=b", &key, 404),
        (Method::Get, "/api/server/web-01?check=a?check=b", &key, 404),
        (Method::Get, "/api/server/web-01?since=a", &key, 404),
        (Method::Get, "/api/server/web-01", "", 403),
        (Method::Post, "/api/server/web-01", &key, 405),
        (Method::Get, "/api/record", "", 403),
        (Method::Post, "/api/record", &key, 405),
        (Method::Get, "/api/record/check", &key, 405),
        (Method::Post, "/api/record/check", "", 403),
        (Method::Post, "/api/record/check?before=1", &key, 404),
        (Method::Get, "/api/record?before=", &key, 404),
        (Method::Get, "/api/record?before=-1", &key, 404),
        (
            Method::Get,
            "/api/record?before=12345678901234567",
            &key,
            404,
        ),
        (Method::Get, "/api/record?before=1&before=2", &key, 404),
        (Method::Get, "/api/record?since=1", &key, 404),
        (Method::Get, "/?since=a", "", 404),
        (Method::Post, "/", "", 405),
        (Method::Get, "/index.html", "", 404),
        (Method::Get, "/../Cargo.toml", "", 404),
        (Method::Get, "/%2e%2e/Cargo.toml", "", 404),
        (Method::Get, "//app.js", "", 404),
    ] {
        let answer = running.send(&running.right(method, path, "", key));
        assert_eq!(answer.status, status, "{method:?} {path}");
        assert!(answer.body.is_empty());
        assert_headers(&answer);
    }
}

/// The server reads one request as two, or takes one that has no end.
#[test]
fn a_request_in_another_form_is_refused() {
    let running = patient(&test_page());
    let code = running.new_code();
    let get = running.right(Method::Get, "/", "", "");
    let post = running.right(Method::Post, "/api/session", &code, "");
    let many = |n: usize| {
        let mut request = get.clone();
        while request.fields.len() < n {
            request.fields.push(("X-Filler", "x".to_string()));
        }
        request.text()
    };
    let put = Request {
        method: "PUT",
        ..get.clone()
    };
    let long = post.with("Content-Length", &["4097"]);
    let huge = post.with("Content-Length", &["99999999999999999999999999"]);
    for (why, text, status) in [
        (
            "a long head",
            get.with("X", &[&"x".repeat(17_000)]).text(),
            431,
        ),
        (
            "a long head with no end",
            format!("GET / HTTP/1.1\r\nX: {}", "x".repeat(17_000)),
            431,
        ),
        ("64 fields", many(64), 200),
        ("65 fields", many(65), 431),
        ("a long body", long.text(), 413),
        ("a length that is no number here", huge.text(), 413),
        ("two requests", get.text() + &get.text(), 400),
        ("two requests with a body", post.text() + &get.text(), 400),
        (
            "chunked",
            post.with("Transfer-Encoding", &["chunked"]).text(),
            400,
        ),
        (
            "two lengths",
            post.with("Content-Length", &["2", "2"]).text(),
            400,
        ),
        ("a sign", post.with("Content-Length", &["+44"]).text(), 400),
        ("no length", post.with("Content-Length", &[]).text(), 400),
        ("a body on GET", get.with_body("x").text(), 400),
        ("HTTP/1.0", get.text().replace("HTTP/1.1", "HTTP/1.0"), 400),
        (
            "a full address",
            get.text()
                .replace("GET /", &format!("GET http://{}/", running.name)),
            400,
        ),
        ("no HTTP", "hello\r\n\r\n".to_string(), 400),
        ("another method", put.text(), 405),
    ] {
        let answer = running.send_text(&text).unwrap_or_else(|| panic!("{why}"));
        assert_eq!(answer.status, status, "{why}");
        assert_headers(&answer);
        running.assert_works(why);
    }
    assert_eq!(running.send(&post).status, 200, "the code was not used");
}

/// A client that is slow or that never reads keeps its place for good.
#[test]
fn a_slow_client_is_cut_off() {
    let mut page = test_page();
    // More than the system takes for a client that never reads, so that the write waits.
    page.files.push(File {
        name: "big.js",
        content_type: "text/javascript",
        bytes: vec![b' '; 16 * 1024 * 1024].leak(),
    });
    let running = start(&page, Duration::from_millis(500), Duration::from_secs(60));
    let mut silent = running.connect();
    assert!(
        read_answer(&mut silent).is_none(),
        "a silent client got an answer"
    );
    running.assert_works("a silent client");

    // Each byte comes well within the limit, and all of them take much longer.
    let mut slow = running.connect();
    let from = Instant::now();
    for byte in running
        .right(Method::Get, "/", "", "")
        .text()
        .bytes()
        .cycle()
    {
        if slow.write_all(&[byte]).is_err() {
            break;
        }
        assert!(
            from.elapsed() < Duration::from_secs(20),
            "one byte at a time"
        );
        thread::sleep(Duration::from_millis(50));
    }
    running.assert_works("one byte at a time");

    let running = start(&page, Duration::from_secs(60), Duration::from_secs(3));
    let big = running.right(Method::Get, "/big.js", "", "").text();
    let deaf: Vec<TcpStream> = (0..PLACES)
        .map(|_| {
            let mut stream = running.connect();
            stream.write_all(big.as_bytes()).unwrap();
            stream
        })
        .collect();
    wait_for_full_places(&running);
    let answer = read_answer(&mut running.connect()).expect("a refusal");
    assert_eq!(
        answer.status, 503,
        "the clients that do not read hold the places"
    );
    wait_for_a_place(&running);
    running.assert_works("clients that never read");
    drop(deaf);
}

/// Requests that wait take every place, keep the session alive, or go on after its end.
#[test]
fn waiting_requests_leave_places_and_end_with_the_session() {
    let running = patient(&test_page());
    let key = running.new_key();
    let ask = |since: &str| {
        let path = format!("/api/state?since={since}");
        running.right(Method::Get, &path, "", &key)
    };
    // The first list is there when the thread has looked at the scope file.
    let mut answer = running.send(&ask("none")).json();
    while answer["trouble"]["kind"] != "scope" {
        answer = running
            .send(&ask(answer["version"].as_str().unwrap()))
            .json();
    }
    let version = answer["version"].as_str().unwrap();
    let before = running.server.last_action();
    let mut waiting: Vec<TcpStream> = (0..4)
        .map(|_| {
            let mut stream = running.connect();
            stream.write_all(ask(version).text().as_bytes()).unwrap();
            stream
        })
        .collect();
    let from = Instant::now();
    while running.server.waiting() < 4 {
        assert!(
            from.elapsed() < Duration::from_secs(30),
            "the requests wait"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(running.send(&ask(version)).status, 503);
    // Without a place, a page still gets the news that it does not have.
    assert_eq!(running.send(&ask("none")).status, 200);
    running.assert_works("four waiting requests");
    assert!(before.is_some());
    assert_eq!(running.server.last_action(), before, "a wait is an action");

    let from = Instant::now();
    let end = running.right(Method::Post, "/api/end", "", &key);
    assert_eq!(running.send(&end).status, 204);
    for stream in &mut waiting {
        assert_eq!(read_answer(stream).unwrap().status, 403);
    }
    assert!(from.elapsed() < SOON, "{:?}", from.elapsed());
    assert_eq!(running.server.waiting(), 0);
}

/// Waits until every place is taken. Several threads accept, so a later connection can be faster than
/// one that is to take a place.
fn wait_for_full_places(running: &Running) {
    let from = Instant::now();
    while running.server.places_taken() < PLACES {
        assert!(from.elapsed() < Duration::from_secs(30), "a place is free");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Waits until a place is free. It takes none itself, so the next connection gets it.
fn wait_for_a_place(running: &Running) {
    let from = Instant::now();
    while running.server.places_taken() == PLACES {
        assert!(
            from.elapsed() < Duration::from_secs(30),
            "no place came back"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Silent connections of the own user take the places, and each more is refused with no wait.
#[test]
fn a_connection_without_a_place_is_refused_at_once() {
    let limit = Duration::from_secs(8);
    let running = start(&test_page(), limit, limit);
    let silent: Vec<TcpStream> = (0..PLACES).map(|_| running.connect()).collect();
    wait_for_full_places(&running);
    let from = Instant::now();
    let more: Vec<TcpStream> = (0..50).map(|_| running.connect()).collect();
    for mut stream in more {
        let answer = read_answer(&mut stream).expect("a refusal");
        assert_eq!(answer.status, 503);
        assert_headers(&answer);
    }
    assert!(from.elapsed() < SOON, "{:?}", from.elapsed());
    wait_for_a_place(&running);
    running.assert_works("16 silent connections");
    drop(silent);
}

/// The user check with a second real user. The table of cases in `caller.rs` runs everywhere, and
/// this needs Linux and a `sudo` that asks for nothing.
#[cfg(target_os = "linux")]
mod another_user {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Stdio};

    use super::*;

    /// Starts `python3` as `nobody`. `None` when this machine does not allow it. In CI, that is a
    /// failure, so the check cannot stay away unseen.
    fn nobody(script: &str, args: &[&str]) -> Option<Child> {
        let sudo = |words: &[&str]| {
            let mut command = Command::new("sudo");
            command
                .args(["-n", "-u", "nobody", "python3", "-c"])
                .args(words);
            command
        };
        let allowed = sudo(&["pass"]).output().is_ok_and(|o| o.status.success());
        if !allowed {
            assert!(
                std::env::var("CI").as_deref() != Ok("true"),
                "CI has to run this test with sudo and python3"
            );
            eprintln!("DID NOT RUN: sudo -n -u nobody python3 does not work here");
            return None;
        }
        let mut words = vec![script];
        words.extend_from_slice(args);
        let child = sudo(&words)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Some(child)
    }

    /// Connects, sends the second argument and prints what comes back.
    const ASK: &str = "
import socket, sys
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 20)
got = b''
try:
    if sys.argv[2]:
        s.sendall(sys.argv[2].encode())
    while True:
        part = s.recv(4096)
        if not part:
            break
        got += part
except ConnectionError:
    pass
print(got.decode())
";

    /// Opens 50 silent connections and holds them until its standard input ends.
    const FLOOD: &str = "
import socket, sys
address = ('127.0.0.1', int(sys.argv[1]))
held = [socket.create_connection(address, 20) for _ in range(50)]
print('ready', flush=True)
sys.stdin.read()
";

    /// Opens connections and closes them again without a pause, until its standard input ends.
    const HAMMER: &str = "
import socket, sys, threading
address = ('127.0.0.1', int(sys.argv[1]))
stop = []
threading.Thread(target=lambda: (sys.stdin.read(), stop.append(1)), daemon=True).start()
count = 0
while not stop:
    s = socket.socket()
    s.setblocking(False)
    s.connect_ex(address)
    s.close()
    count += 1
    if count == 1000:
        print('ready', flush=True)
";

    #[test]
    fn gets_nothing_also_with_the_code() {
        let running = patient(&test_page());
        let port = running.name.split_once(':').unwrap().1;
        let code = running.new_code();
        let session = running.right(Method::Post, "/api/session", &code, "");
        for (request, silent) in [(String::new(), true), (session.text(), false)] {
            let Some(child) = nobody(ASK, &[port, &request]) else {
                return;
            };
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let got = String::from_utf8(out.stdout).unwrap();
            // The refusal does not wait for the client, so it can be lost when the client has sent
            // something. It is never anything else.
            let refused = got.starts_with("HTTP/1.1 403 ") && !got.contains("key");
            assert!(refused || (!silent && got.trim().is_empty()), "{got}");
        }
        assert_eq!(running.send(&session).status, 200, "the code still works");
        assert_eq!(running.told.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn takes_no_place_and_no_time() {
        let running = patient(&test_page());
        let port = running.name.split_once(':').unwrap().1;
        let Some(mut child) = nobody(FLOOD, &[port]) else {
            return;
        };
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
        running.assert_works("50 connections of another user");
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }

    /// The connections that the system dropped at a full queue, and those that it put into one, since
    /// the start of the machine or the container.
    fn dropped_and_queued() -> (u64, u64) {
        let count = |file: &str, group: &str, name: &str| -> u64 {
            let text = fs::read_to_string(file).unwrap();
            // Two lines of each group: the names, then the numbers.
            let mut lines = text.lines().filter_map(|l| l.strip_prefix(group));
            let (names, numbers) = (lines.next().unwrap(), lines.next().unwrap());
            let at = names.split_whitespace().position(|n| n == name).unwrap();
            let number = numbers.split_whitespace().nth(at).unwrap();
            number.parse().unwrap()
        };
        (
            count("/proc/net/netstat", "TcpExt:", "ListenOverflows"),
            count("/proc/net/snmp", "Tcp:", "PassiveOpens"),
        )
    }

    /// The server takes connections more slowly than one program of another user opens them. The
    /// queue then fills, and the system drops connections of the person too. The drops are counted,
    /// because a page that loads in time can be luck. A slow check of the user alone does not fill
    /// the queue any more, because closed connections are refused before it. The known limit before
    /// Linux 6.9 (`caller.rs`) is another one, and this test does not look for it.
    #[test]
    fn cannot_stop_the_page_with_connections_without_a_pause() {
        let running = patient(&test_page());
        let port = running.name.split_once(':').unwrap().1;
        let Some(mut child) = nobody(HAMMER, &[port]) else {
            return;
        };
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
        let before = dropped_and_queued();
        let from = Instant::now();
        while from.elapsed() < Duration::from_secs(4) {
            running.assert_works("connections of another user without a pause");
            thread::sleep(Duration::from_millis(50));
        }
        let after = dropped_and_queued();
        let (dropped, queued) = (after.0 - before.0, after.1 - before.1);
        assert!(
            dropped * 10 < dropped + queued,
            "the queue was full: {dropped} connections dropped, {queued} queued"
        );
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }
}
