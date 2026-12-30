//! The small server behind `seawall web`: one page on 127.0.0.1 for the person who started it.
//!
//! Own code over the standard library, with `httparse` for the head of a request. One thread and one
//! request for each connection. Every connection and every request passes the same checks before any
//! route, in the order of [`PageServer::run`] and `answer`.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, ErrorKind, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use gateway::role::{APPROVERS_GROUP, OPERATORS_GROUP, Role, in_group, role_for};
use nix::sys::socket::{Backlog, listen};
use nix::unistd::{Uid, User};
use protocol::args::valid_plan_id;
use serde_json::{Value, json};

use crate::caller;
use crate::detail::Question;
use crate::follow::{Ask, Follow, Paths};
use crate::page::{File, Page};
use crate::request::{Fault, Field, Head, Method, Timed, read_head};
use crate::session::{CodeAnswer, Sessions, now};
use crate::text::safe;

/// The connections that are served at once.
const PLACES: usize = 16;
/// The threads that accept connections. With one, a program of another user that connects without a
/// pause fills the queue of waiting connections, and the system then drops those of the person too.
const ACCEPTING: usize = 4;
/// The requests that can wait for news at once. They hold places too, so there are fewer of them.
const WAITING: usize = 4;
/// How many numbers the program tries for its port.
const PORT_TRIES: usize = 100;
/// The pause after a failed accept, so an error such as too many open files does not spin the loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);
/// The most bytes that are read and dropped after an answer.
const MOST_DROPPED: usize = 64 * 1024;
/// The page may load its own files and ask its own server, and nothing else.
const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types seawall";

/// Why the server did not start.
#[derive(Debug)]
pub enum StartError {
    /// The system does not say which user a connection belongs to, so the user check cannot work.
    UserCheck(io::Error),
    /// No port on 127.0.0.1.
    Bind(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            StartError::UserCheck(e) => {
                write!(f, "the kernel does not say who owns a connection: {e}")
            }
            StartError::Bind(e) => write!(f, "a port on 127.0.0.1: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// What a test sets to another value.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    /// The user whose connections are served, and whom the page names.
    pub(crate) uid: u32,
    /// The time for a whole request.
    pub(crate) read: Duration,
    /// The time for a whole answer.
    pub(crate) write: Duration,
    /// The time to read and drop what a client sends after its request.
    pub(crate) close: Duration,
    /// The time that a request waits for news. The page gives up after 30 seconds.
    pub(crate) wait: Duration,
    /// The time that a request waits for an answer from the thread of the record.
    pub(crate) detail: Duration,
}

/// What a request can ask for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    File(File),
    /// Changes a code for the key of a new session.
    Session,
    /// The user, the role and the list of servers. With `since`, it waits for news.
    State,
    /// The detail of one server. Its path in the list of routes ends with `/`, and the name of the
    /// server follows. With `check`, it has the detail of that check too.
    Server,
    /// The detail of one fix, for reading. Its plan id follows the path in the list of routes.
    Fix,
    /// The newest lines of the record. With `before`, the lines before that one.
    Record,
    /// Reads the whole record again.
    CheckRecord,
    /// Ends the session.
    End,
}

#[derive(Clone, Debug)]
pub(crate) struct Route {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) action: Action,
}

/// Every route of the server. The test of the checks is made from this list, so a new route cannot
/// skip one unseen. There is no route that approves, undoes, declines, stops or resumes, and none
/// may come: those need the terminal.
///
/// Every request with a valid key counts as an action of the person and keeps the session alive, but
/// not one with `since`, not one for a server or a fix and not one for lines of the record: the page sends
/// those by itself.
pub(crate) fn routes(page: &Page) -> Vec<Route> {
    let route = |method, path: &str, action| Route {
        method,
        path: path.to_string(),
        action,
    };
    let mut routes = vec![
        route(Method::Post, SESSION_PATH, Action::Session),
        route(Method::Get, STATE_PATH, Action::State),
        route(Method::Get, SERVER_PATH, Action::Server),
        route(Method::Get, FIX_PATH, Action::Fix),
        route(Method::Get, RECORD_PATH, Action::Record),
        route(Method::Post, "/api/record/check", Action::CheckRecord),
        route(Method::Post, "/api/end", Action::End),
    ];
    for file in &page.files {
        let path = match file.name {
            "index.html" => "/".to_string(),
            name => format!("/{name}"),
        };
        routes.push(route(Method::Get, &path, Action::File(*file)));
    }
    routes
}

const SESSION_PATH: &str = "/api/session";
const STATE_PATH: &str = "/api/state";
const SERVER_PATH: &str = "/api/server/";
const FIX_PATH: &str = "/api/fix/";
const RECORD_PATH: &str = "/api/record";

#[derive(Debug)]
struct Shared {
    routes: Vec<Route>,
    /// `127.0.0.1:<port>`, the only name of this server.
    name: String,
    settings: Settings,
    sessions: Mutex<Sessions>,
    places_taken: AtomicUsize,
    waiting: AtomicUsize,
    follow: Arc<Follow>,
}

impl Shared {
    /// Nothing between the assignments of one change can panic, so a poisoned lock holds a whole
    /// state.
    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One of the places for a connection. It comes back when the value is dropped, also by a panic.
struct Place(Arc<Shared>);

impl Place {
    fn take(shared: &Arc<Shared>) -> Option<Place> {
        // One step, because several threads take places.
        shared
            .places_taken
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken < PLACES).then_some(taken + 1)
            })
            .ok()
            .map(|_| Place(Arc::clone(shared)))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.places_taken.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One of the places for a request that waits.
struct Wait<'a>(&'a AtomicUsize);

impl Wait<'_> {
    fn take(waiting: &AtomicUsize) -> Option<Wait<'_>> {
        waiting
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken < WAITING).then_some(taken + 1)
            })
            .ok()
            .map(|_| Wait(waiting))
    }
}

impl Drop for Wait<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The server, bound to its port.
#[derive(Debug)]
pub struct PageServer {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl PageServer {
    /// Binds a random port of 127.0.0.1 and starts to read the record. It serves nobody before
    /// [`PageServer::run`].
    pub fn start(page: Page, paths: Paths) -> Result<PageServer, StartError> {
        PageServer::start_with(
            &page,
            Settings {
                uid: Uid::effective().as_raw(),
                read: Duration::from_secs(10),
                write: Duration::from_secs(10),
                close: Duration::from_secs(1),
                wait: Duration::from_secs(25),
                detail: Duration::from_secs(5),
            },
            paths,
        )
    }

    pub(crate) fn start_with(
        page: &Page,
        settings: Settings,
        paths: Paths,
    ) -> Result<PageServer, StartError> {
        caller::works(settings.uid).map_err(StartError::UserCheck)?;
        // Not port 0: macOS then counts up. The next port must not be a number that another program
        // can guess and hold before, because that program can leave a service worker in the browser.
        let listener = bind(|| rand::random_range(32768..=65535)).map_err(StartError::Bind)?;
        let port = listener.local_addr().map_err(StartError::Bind)?.port();
        Ok(PageServer {
            listener,
            shared: Arc::new(Shared {
                routes: routes(page),
                name: format!("127.0.0.1:{port}"),
                settings,
                sessions: Mutex::default(),
                places_taken: AtomicUsize::new(0),
                waiting: AtomicUsize::new(0),
                follow: Follow::start(paths, move || {
                    user(settings.uid).is_ok_and(|(_, role)| role.is_some())
                }),
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn places_taken(&self) -> usize {
        self.shared.places_taken.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.shared.waiting.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn last_action(&self) -> Option<Duration> {
        self.shared.sessions().last_action()
    }

    /// Makes a new code and gives the address with it. The old code and the session end.
    pub fn new_address(&self) -> String {
        let code = self.shared.sessions().new_code(now());
        self.shared.follow.wake();
        format!("http://{}/#code={code}", self.shared.name)
    }

    /// Serves until the program ends. It calls `used_twice` when a code is used for the second
    /// time: somebody else can have been first, and the session is over.
    pub fn run(&self, used_twice: impl Fn() + Send + Sync + 'static) -> ! {
        let used_twice = Arc::new(used_twice);
        thread::scope(|scope| {
            for _ in 1..ACCEPTING {
                // When a thread cannot start, the others go on.
                let _ = thread::Builder::new().spawn_scoped(scope, || self.accept_all(&used_twice));
            }
            self.accept_all(&used_twice)
        })
    }

    /// Takes one connection after the other. Several threads run it on the one listener.
    fn accept_all(&self, used_twice: &Arc<impl Fn() + Send + Sync + 'static>) -> ! {
        loop {
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                // The client was faster than this loop. That is no reason to let others wait.
                Err(e) if e.kind() == ErrorKind::ConnectionAborted => continue,
                Err(_) => {
                    thread::sleep(ACCEPT_PAUSE);
                    continue;
                }
            };
            // Before it takes a place and before a byte of it is read.
            if !caller::is_own(&stream, self.shared.settings.uid) {
                turn_away(&stream, 403);
                continue;
            }
            let Some(place) = Place::take(&self.shared) else {
                turn_away(&stream, 503);
                continue;
            };
            let shared = Arc::clone(&self.shared);
            let used_twice = Arc::clone(used_twice);
            // When no thread can start, the connection and its place are dropped here.
            let _ = thread::Builder::new().spawn(move || {
                let twice = serve(&shared, &stream);
                // A terminal that stopped its output can hold this thread, but no place.
                drop(stream);
                drop(place);
                if twice {
                    used_twice();
                }
            });
        }
    }
}

/// Binds 127.0.0.1 with the numbers that `next` gives, until one is free.
fn bind(mut next: impl FnMut() -> u16) -> io::Result<TcpListener> {
    let mut tries = 1;
    loop {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, next())) {
            Err(e) if e.kind() == ErrorKind::AddrInUse && tries < PORT_TRIES => tries += 1,
            Err(e) => return Err(e),
            Ok(listener) => {
                // The standard library lets 128 connections wait. When another user fills that, the
                // system drops the connection of the person. The system of the client tries again
                // after a second and then after longer and longer pauses, and each try can be
                // dropped too. This takes the most that the system's headers name: 4096 on Linux.
                listen(&listener, Backlog::MAXCONN)?;
                return Ok(listener);
            }
        }
    }
}

/// Answers a connection that gets no place. It runs in a thread that accepts, so it never waits: one
/// write, which can be lost, and no reading.
fn turn_away(mut stream: &TcpStream, status: u16) {
    if stream.set_nonblocking(true).is_ok() {
        let _ = stream.write(&Answer::bare(status).bytes());
    }
}

/// Serves the one request of a connection. It gives true when the request used a code for the second
/// time.
fn serve(shared: &Shared, stream: &TcpStream) -> bool {
    let mut input = Timed::new(stream, shared.settings.read);
    let mut twice = false;
    let answer = match answer(shared, &mut input, &mut twice) {
        Ok(answer) => answer,
        Err(Fault::Status(status)) => Answer::bare(status),
        Err(Fault::Gone) => return twice,
    };
    let written = Timed::new(stream, shared.settings.write).write_all(&answer.bytes());
    if written.is_ok() {
        Timed::new(stream, shared.settings.close).close(MOST_DROPPED);
    }
    twice
}

const NO: Fault = Fault::Status(403);

/// Reads the request, makes the checks in their order and only then looks for the route.
fn answer(shared: &Shared, input: &mut Timed, twice: &mut bool) -> Result<Answer, Fault> {
    let mut head = read_head(input)?;
    if !is_from_own_page(&head, &shared.name) {
        return Err(NO);
    }
    let body = head.read_body(input)?.to_vec();
    let mut new_key = None;
    let mut own_key = "";
    let (path, asks) = split(&head.target);
    if head.method == Method::Post && head.target == SESSION_PATH {
        // The lock is only held for the code.
        let code = code_of(&body).ok_or(NO)?;
        let answer = shared.sessions().use_code(&code, now());
        match answer {
            CodeAnswer::Key(key) => new_key = Some(key),
            CodeAnswer::No => return Err(NO),
            CodeAnswer::UsedTwice => {
                *twice = true;
                shared.follow.wake();
                return Err(NO);
            }
        }
    } else if head.target.starts_with("/api/") {
        own_key = match &head.authorization {
            Field::One(value) => value.strip_prefix("Bearer ").ok_or(NO)?,
            _ => return Err(NO),
        };
        let mut sessions = shared.sessions();
        let good = match asks {
            Asks::Since(_) | Asks::Server(_) | Asks::Fix(_) | Asks::Record(_) => {
                sessions.alive(own_key, now())
            }
            Asks::Nothing => sessions.action(own_key, now()),
        };
        if !good {
            return Err(NO);
        }
    }

    let mut known = shared.routes.iter().filter(|r| r.path == path);
    let Some(route) = known.clone().find(|r| r.method == head.method) else {
        let status = if known.next().is_some() { 405 } else { 404 };
        return Err(Fault::Status(status));
    };
    Ok(match route.action {
        Action::File(file) => Answer {
            status: 200,
            content_type: Some(file.content_type),
            body: Cow::Borrowed(file.bytes),
        },
        Action::Session => Answer::json(&json!({"key": new_key.ok_or(NO)?})),
        Action::State => {
            let list = match asks {
                Asks::Nothing | Asks::Server(_) | Asks::Fix(_) | Asks::Record(_) => {
                    shared.follow.all()
                }
                Asks::Since(since) => {
                    // A request with news waiting for it needs no place. So a page that is loaded
                    // again and again gets its news while the old connections still hold the places.
                    let wait = Wait::take(&shared.waiting);
                    if wait.is_none() && !shared.follow.has_news(since) {
                        return Err(Fault::Status(503));
                    }
                    let alive = || shared.sessions().alive(own_key, now());
                    let limit = shared.settings.wait;
                    shared.follow.wait(since, limit, alive).ok_or(NO)?
                }
            };
            match state(shared.settings.uid, list) {
                Ok(state) => Answer::json(&state),
                Err(_) => Answer::bare(500),
            }
        }
        Action::Server => {
            // The path alone, without the name of a server.
            let Asks::Server(question) = asks else {
                return Err(Fault::Status(404));
            };
            Answer::json(&ask(shared, own_key, Ask::Detail(question))?)
        }
        Action::Fix => {
            let Asks::Fix(id) = asks else {
                return Err(Fault::Status(404));
            };
            Answer::json(&ask(shared, own_key, Ask::Fix(id.to_string()))?)
        }
        Action::Record => {
            let Asks::Record(before) = asks else {
                return Err(Fault::Status(404));
            };
            Answer::json(&ask(shared, own_key, Ask::Record(before))?)
        }
        Action::CheckRecord => {
            ask(shared, own_key, Ask::CheckAgain)?;
            Answer::bare(204)
        }
        Action::End => {
            shared.sessions().end(own_key);
            shared.follow.wake();
            Answer::bare(204)
        }
    })
}

/// The answer of the thread of the record.
fn ask(shared: &Shared, own_key: &str, question: Ask) -> Result<Value, Fault> {
    let answer = shared.follow.ask(question, shared.settings.detail);
    // The session can end during the wait.
    if !shared.sessions().alive(own_key, now()) {
        return Err(NO);
    }
    match answer {
        Some(answer) => answer.ok_or(Fault::Status(404)),
        None => Err(Fault::Status(503)),
    }
}

/// What the address of a request asks for beside its route.
enum Asks<'a> {
    Nothing,
    /// The news since this version.
    Since(&'a str),
    Server(Question),
    /// The fix with this plan id.
    Fix(&'a str),
    /// The lines of the record before this one, or the newest.
    Record(Option<u64>),
}

/// The path of the route of a request, and what the address asks for. Only three routes have a query, and
/// each one in one form, so every other `?` stays a part of the path and finds no route. A name in the
/// address is only compared with the names that the program knows.
fn split(target: &str) -> (&str, Asks<'_>) {
    let form = |text: &str, most, more: &[u8]| {
        let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || more.contains(&b);
        (1..=most).contains(&text.len()) && text.bytes().all(good)
    };
    if let Some((STATE_PATH, since)) = target.split_once("?since=")
        && form(since, 64, b"-")
    {
        return (STATE_PATH, Asks::Since(since));
    }
    if target == RECORD_PATH {
        return (RECORD_PATH, Asks::Record(None));
    }
    // 16 digits always fit into the number.
    if let Some((RECORD_PATH, before)) = target.split_once("?before=")
        && (1..=16).contains(&before.len())
        && before.bytes().all(|b| b.is_ascii_digit())
        && let Ok(before) = before.parse()
    {
        return (RECORD_PATH, Asks::Record(Some(before)));
    }
    if let Some(id) = target.strip_prefix(FIX_PATH)
        && valid_plan_id(id)
    {
        return (FIX_PATH, Asks::Fix(id));
    }
    if let Some(rest) = target.strip_prefix(SERVER_PATH) {
        let (server, check) = match rest.split_once("?check=") {
            Some((server, check)) => (server, Some(check)),
            None => (rest, None),
        };
        if form(server, 63, b".-") && check.is_none_or(|check| form(check, 64, b".-")) {
            let question = Question {
                server: server.to_string(),
                check: check.map(str::to_string),
            };
            return (SERVER_PATH, Asks::Server(question));
        }
    }
    (target, Asks::Nothing)
}

/// Whether the request came from the page of this server, or from the address line for the page
/// itself. `name` is the server's own `127.0.0.1:<port>`.
fn is_from_own_page(head: &Head, name: &str) -> bool {
    // A foreign name that points to 127.0.0.1 arrives with that name.
    let host = matches!(&head.host, Field::One(host) if host == name);
    let origin = match &head.origin {
        Field::Missing => head.method != Method::Post,
        Field::One(origin) => origin.strip_prefix("http://") == Some(name),
        Field::Many => false,
    };
    let site = match &head.fetch_site {
        Field::Missing => true,
        Field::One(site) if site == "none" => head.method == Method::Get && head.target == "/",
        Field::One(site) => site == "same-origin",
        Field::Many => false,
    };
    host && origin && site && head.authorization != Field::Many
}

/// The code in the body of a request for a session.
fn code_of(body: &[u8]) -> Option<String> {
    let body: Value = serde_json::from_slice(body).ok()?;
    Some(body.get("code")?.as_str()?.to_string())
}

/// The answer to `/api/state`: the list with the user and the role, which are a text for the person
/// and no right. The gateway decides on each request by itself.
fn state(uid: u32, mut list: Value) -> nix::Result<Value> {
    let (name, role) = user(uid)?;
    list["user"] = json!(safe(&name));
    list["role"] = json!(role.map(Role::name));
    Ok(list)
}

/// The name of a user and its role now. A user without a name in the system has its number.
fn user(uid: u32) -> nix::Result<(String, Option<Role>)> {
    let user = User::from_uid(Uid::from_raw(uid))?;
    let role = match &user {
        Some(user) => role_for(
            in_group(user, OPERATORS_GROUP)?,
            in_group(user, APPROVERS_GROUP)?,
        ),
        None => None,
    };
    let name = user.map_or_else(|| uid.to_string(), |user| user.name);
    Ok((name, role))
}

struct Answer {
    status: u16,
    content_type: Option<&'static str>,
    body: Cow<'static, [u8]>,
}

impl Answer {
    /// An answer with no body, which gives no detail.
    fn bare(status: u16) -> Answer {
        Answer {
            status,
            content_type: None,
            body: Cow::Borrowed(&[]),
        }
    }

    fn json(value: &Value) -> Answer {
        Answer {
            status: 200,
            content_type: Some("application/json"),
            body: Cow::Owned(value.to_string().into_bytes()),
        }
    }

    /// The whole answer. Every one has the same headers, a refusal too. There is no `Access-Control`
    /// header and no cookie: a cookie belongs to an address and not to a port, so the browser sends it
    /// to the programs of other users too.
    fn bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            204 => "No Content",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Content Too Large",
            431 => "Request Header Fields Too Large",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\n\
             Content-Security-Policy: {CONTENT_POLICY}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Cache-Control: no-store\r\n\
             Referrer-Policy: no-referrer\r\n\
             Cross-Origin-Opener-Policy: same-origin\r\n\
             Cross-Origin-Resource-Policy: same-origin\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n",
            self.status,
            self.body.len(),
        );
        if let Some(content_type) = self.content_type {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The program gives up, or takes the port of somebody else, when a number is in use.
    #[test]
    fn a_port_in_use_leads_to_another_one() {
        let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let taken = taken.local_addr().map(|a| (taken, a.port())).unwrap();
        let mut tries = 0;
        let bound = bind(|| {
            tries += 1;
            // Port 0 is one that is free.
            if tries < 3 { taken.1 } else { 0 }
        })
        .unwrap();
        assert_eq!(tries, 3);
        assert!(bound.local_addr().unwrap().ip().is_loopback());

        let mut tries = 0;
        let error = bind(|| {
            tries += 1;
            taken.1
        })
        .unwrap_err();
        assert_eq!((tries, error.kind()), (100, ErrorKind::AddrInUse));
    }
}
