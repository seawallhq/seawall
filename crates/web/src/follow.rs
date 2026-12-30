//! The list of servers in memory, kept new while the record grows.
//!
//! One thread owns the [`Source`]. It builds the list, compares it with the last one and wakes the
//! requests that wait for news. A second thread looks at the gateway, so a gateway that hangs does
//! not hold the first one. A request reads only the list in memory.
//!
//! A request for the detail of a server or of a fix, or for a part of the record needs lines of the record, and
//! only the thread of the [`Source`] can read them. A new check of the record is its work too. So the
//! request puts an [`Ask`] into a channel and waits. The thread
//! takes at most one question between two looks at the record.
//!
//! Each change has a number, and each server keeps the number of its last change. So a page that
//! names the version that it has gets only what is new.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use ::gateway::scope::{self, Scope};
use checks::Library;
use serde_json::{Value, json};

use crate::detail::{Question, detail};
use crate::fixes;
use crate::fold::Phase;
use crate::gateway::{About, Gateway, PAUSE, Says, Why};
use crate::list::{Hidden, List, Live, hidden, shown, trouble};
use crate::record::record;
use crate::sentence::Titles;
use crate::source::{POLL, Source, Trouble};

/// The least time between two lists.
const BURST: Duration = Duration::from_millis(250);
/// The clock alone changes a list too: a server gets old without a line.
const CLOCK: Duration = Duration::from_secs(60);
/// The pause between two reads of the scope file.
const SCOPE: Duration = Duration::from_secs(5);
/// A list that nobody looked after for this time is not shown. The thread that does it has a much
/// shorter round, so it is gone.
const DEAD: Duration = Duration::from_secs(30);
/// How often a waiting request looks whether the thread still lives.
const ROUND: Duration = Duration::from_secs(5);
/// The questions that can wait for the thread at once.
const QUESTIONS: usize = 8;

/// The most opened fixes that the thread keeps in mind at once.
const MOST_WATCHED: usize = 8;
/// So long after the last question from a page, a fix still counts as open. An open page asks more often.
const WATCHED: Duration = Duration::from_secs(120);

/// The files and the socket that the list comes from.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The folder of the record.
    pub record: PathBuf,
    /// The scope file.
    pub scope: PathBuf,
    /// The socket of the gateway.
    pub socket: PathBuf,
}

/// The time now in Unix seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// The newest list, with the number of the last change of each server.
#[derive(Debug)]
struct Snapshot {
    list: List,
    number: u64,
    changed: BTreeMap<String, u64>,
    /// The last time that the thread looked for news.
    looked: Instant,
}

/// What a request wants from the thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ask {
    /// The detail of a server.
    Detail(Question),
    /// The newest lines of the record, or those before the line with this `seq`.
    Record(Option<u64>),
    /// The detail of the fix with this plan id.
    Fix(String),
    /// A new read of the whole record. While one goes on, it changes nothing.
    CheckAgain,
}

/// A question that waits for the thread.
#[derive(Debug)]
struct Asked {
    question: Ask,
    /// After this time, nobody waits for the answer.
    until: Instant,
    /// It takes `None` for a server or a check that nobody knows.
    answer: SyncSender<Option<Value>>,
}

/// The list and those who wait for it.
#[derive(Debug)]
pub(crate) struct Follow {
    questions: SyncSender<Asked>,
    /// A random part of this start of the program. A version of an earlier start is no version here.
    start: String,
    snapshot: Mutex<Snapshot>,
    news: Condvar,
    live: Mutex<Live>,
    /// What to ask the gateway about.
    open: Mutex<Open>,
    /// Says that the questions about the plans changed.
    changed: SyncSender<()>,
}

/// What the record leaves open, so only the gateway knows more.
#[derive(Debug, Clone, Default)]
struct Open {
    /// The runs without an end line, the newest first.
    runs: Vec<String>,
    /// The plans, the most important first.
    plans: Vec<(String, About)>,
}

/// No holder of these locks can panic between two parts of one change, so a poisoned lock holds a
/// whole value.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Follow {
    /// The list, with what its two threads receive: the questions, and the word that something is new.
    fn new() -> (Follow, Receiver<Asked>, Receiver<()>) {
        let (questions, asked) = sync_channel(QUESTIONS);
        // One word is enough for all changes that nobody looked at yet.
        let (changed, changes) = sync_channel(1);
        let follow = Follow {
            questions,
            start: format!("{:08x}", rand::random::<u32>()),
            snapshot: Mutex::new(Snapshot {
                list: hidden(None, reading((0, 0))),
                number: 0,
                changed: BTreeMap::new(),
                looked: Instant::now(),
            }),
            news: Condvar::new(),
            live: Mutex::default(),
            open: Mutex::default(),
            changed,
        };
        (follow, asked, changes)
    }

    /// A list that no thread changes.
    #[cfg(test)]
    pub(crate) fn of(start: &str, list: List) -> Follow {
        let follow = Follow {
            start: start.to_string(),
            ..Follow::new().0
        };
        follow.publish(list);
        follow
    }

    /// Starts the two threads. They end after the last use of the answer. `may_ask` says whether the
    /// gateway takes a question from this user.
    pub(crate) fn start(paths: Paths, may_ask: impl Fn() -> bool + Send + 'static) -> Arc<Follow> {
        let (follow, asked, changes) = Follow::new();
        let follow = Arc::new(follow);
        let weak = Arc::downgrade(&follow);
        let gateway = Gateway::new(paths.socket.clone());
        // When a thread cannot start, the list gets old and says so, or shows no run.
        let _ = thread::Builder::new().spawn(move || ask(&weak, gateway, may_ask, &changes));
        let weak = Arc::downgrade(&follow);
        let _ = thread::Builder::new().spawn(move || read(&weak, &paths, &asked));
        follow
    }

    /// Takes the next list and wakes the waiting requests when something in it is new.
    pub(crate) fn publish(&self, list: List) {
        let mut guard = lock(&self.snapshot);
        let snapshot = &mut *guard;
        snapshot.looked = Instant::now();
        if snapshot.list == list {
            return;
        }
        snapshot.number += 1;
        // A server that comes back is not in the last list, so it counts as changed.
        for (name, row) in &list.servers {
            if snapshot.list.servers.get(name) != Some(row) {
                snapshot.changed.insert(name.clone(), snapshot.number);
            }
        }
        snapshot.list = list;
        drop(guard);
        self.news.notify_all();
    }

    fn still_looks(&self) {
        lock(&self.snapshot).looked = Instant::now();
    }

    /// Wakes the waiting requests, so that each one looks at its session again.
    pub(crate) fn wake(&self) {
        // With the lock, no request is between its look and its wait.
        drop(lock(&self.snapshot));
        self.news.notify_all();
    }

    /// An answer from the thread of the record. The inner `None` is the answer for a
    /// server or a check that nobody knows. The outer one says that no answer came within `limit`, that
    /// too many questions wait, or that the thread is gone.
    pub(crate) fn ask(&self, question: Ask, limit: Duration) -> Option<Option<Value>> {
        let (answer, answers) = sync_channel(1);
        let asked = Asked {
            question,
            until: Instant::now() + limit,
            answer,
        };
        self.questions.try_send(asked).ok()?;
        answers.recv_timeout(limit).ok()
    }

    fn version(&self, snapshot: &Snapshot) -> String {
        if snapshot.looked.elapsed() > DEAD {
            return format!("{}-stopped", self.start);
        }
        format!("{}-{}", self.start, snapshot.number)
    }

    /// The answer for a page that has the version `since`, or has nothing.
    fn answer(&self, snapshot: &Snapshot, since: Option<&str>) -> Value {
        let version = self.version(snapshot);
        let mut answer = if version.ends_with("stopped") {
            json!({"trouble": {"kind": "stopped"}, "servers": []})
        } else {
            let known = since
                .and_then(|since| since.strip_prefix(&self.start)?.strip_prefix('-'))
                .and_then(|number| number.parse::<u64>().ok())
                .filter(|number| *number <= snapshot.number);
            let new = |name: &String| known.is_none_or(|known| snapshot.changed[name] > known);
            let servers = snapshot.list.servers.iter();
            let servers: Vec<&Value> = servers
                .filter(|(name, _)| new(name))
                .map(|(_, row)| row)
                .collect();
            let mut answer = snapshot.list.shared.clone();
            answer["servers"] = json!(servers);
            answer["all"] = json!(known.is_none());
            if answer.get("trouble").is_none() {
                answer["now"] = json!(unix_now());
            }
            answer
        };
        answer["names"] = json!(snapshot.list.names);
        answer["version"] = json!(version);
        answer
    }

    /// The whole list.
    pub(crate) fn all(&self) -> Value {
        self.answer(&lock(&self.snapshot), None)
    }

    /// Whether [`Follow::wait`] with this version ends at once.
    pub(crate) fn has_news(&self, since: &str) -> bool {
        self.version(&lock(&self.snapshot)) != since
    }

    /// What changed since the version of the page. It waits up to `limit` for something new. `None`
    /// when `alive` says no, which it asks after each wake.
    pub(crate) fn wait(
        &self,
        since: &str,
        limit: Duration,
        mut alive: impl FnMut() -> bool,
    ) -> Option<Value> {
        let end = Instant::now() + limit;
        let mut snapshot = lock(&self.snapshot);
        loop {
            if !alive() {
                return None;
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() || self.version(&snapshot) != since {
                return Some(self.answer(&snapshot, Some(since)));
            }
            snapshot = self
                .news
                .wait_timeout(snapshot, left.min(ROUND))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

fn reading<'a>(read: (u64, u64)) -> Hidden<'a> {
    Hidden::Record {
        trouble: &Trouble::Reading,
        read,
    }
}

/// The thread that looks at the gateway. Between two looks, it asks only what is new about the plans.
fn ask(
    weak: &Weak<Follow>,
    mut gateway: Gateway,
    may_ask: impl Fn() -> bool,
    changes: &Receiver<()>,
) {
    while let Some(follow) = weak.upgrade() {
        let open = lock(&follow.open).clone();
        let may = !(open.runs.is_empty() && open.plans.is_empty()) && may_ask();
        let live = gateway.look(&open.runs, &open.plans, may, unix_now());
        *lock(&follow.live) = live;
        drop(follow);
        let next = Instant::now() + PAUSE;
        let left = || next.saturating_duration_since(Instant::now());
        // It ends at once when the last use of the list is over, and so does the loop.
        while !left().is_zero() && changes.recv_timeout(left()).is_ok() {
            let Some(follow) = weak.upgrade() else {
                return;
            };
            let plans = lock(&follow.open).plans.clone();
            let (counts, changes) = gateway.ask_new(&plans, may_ask());
            let mut live = lock(&follow.live);
            (live.plans, live.changes) = (counts, changes);
        }
    }
}

/// The thread that follows the record.
fn read(follow: &Weak<Follow>, paths: &Paths, asked: &Receiver<Asked>) {
    let library = Library::built_in().expect("the tests check the library of this program");
    let titles = Titles::new(&library);
    let mut reader = Reader {
        source: Source::open(&paths.record),
        scope: scope::load(&paths.scope),
        scope_read: Instant::now(),
        seen: None,
        live: Live::default(),
        watched: Vec::new(),
        built: None,
        due: true,
    };
    while let Some(follow) = follow.upgrade() {
        let pause = reader.round(&follow, paths, &library);
        drop(follow);
        let next = match pause {
            None => asked.try_recv().ok(),
            // It ends at once when the last use of the list is over, and so does the loop.
            Some(pause) => asked.recv_timeout(pause).ok(),
        };
        // One question, and then the record again. So questions never stop the thread from following.
        if let Some(asked) = next
            && Instant::now() < asked.until
        {
            // The request can give up at this moment. Then nobody takes the answer.
            let _ = asked
                .answer
                .try_send(reader.answer(&asked.question, &library, &titles));
        }
    }
}

/// Whether the view is whole, the checked bytes, all bytes, and the line that was taken back.
type Seen = (bool, u64, u64, Option<u64>);

/// What the thread keeps between two looks.
struct Reader {
    source: Source,
    scope: Result<Scope, String>,
    scope_read: Instant,
    /// How far the record was read at the last look, or its trouble.
    seen: Option<Result<Seen, Trouble>>,
    live: Live,
    /// The fixes that a page asked about and the gateway can say more about, the newest question first.
    watched: Vec<(String, Instant)>,
    /// The time of the last list.
    built: Option<Instant>,
    /// Whether something changed since the last list.
    due: bool,
}

impl Reader {
    /// Does one piece of work and gives the pause after it.
    fn round(&mut self, follow: &Follow, paths: &Paths, library: &Library) -> Option<Duration> {
        let mut new = self.built.is_none_or(|built| built.elapsed() >= CLOCK);
        let more = self.source.advance(unix_now());
        let seen = self
            .source
            .view()
            .map(|view| (view.whole, view.checked, view.total, view.taken_back))
            .map_err(Trouble::clone);
        // While it reads, only the percent moves.
        if self.seen.as_ref() != Some(&seen) || seen == Err(Trouble::Reading) {
            self.seen = Some(seen);
            new = true;
        }
        if self.scope_read.elapsed() >= SCOPE {
            self.scope = scope::load(&paths.scope);
            self.scope_read = Instant::now();
            new = true;
        }
        let live = lock(&follow.live).clone();
        if self.live != live {
            self.live = live;
            new = true;
        }
        self.due |= new;
        let wait = self.built.map_or(Duration::ZERO, |built| {
            BURST.saturating_sub(built.elapsed())
        });
        if self.due && wait.is_zero() {
            follow.publish(self.list(follow, library));
            self.built = Some(Instant::now());
            self.due = false;
        } else {
            follow.still_looks();
        }
        match (more, self.due) {
            (true, _) => None,
            (false, true) => Some(wait),
            (false, false) => Some(POLL),
        }
    }

    fn answer(&mut self, ask: &Ask, library: &Library, titles: &Titles) -> Option<Value> {
        match ask {
            Ask::Detail(question) => self.detail(question, library),
            Ask::Fix(id) => self.fix(id, library),
            // The scope file says nothing about the lines, so a broken one hides none.
            Ask::Record(before) => Some(record(&mut self.source, titles, *before)),
            Ask::CheckAgain => {
                self.source.check_again();
                Some(Value::Null)
            }
        }
    }

    /// The detail of a server. It holds the reason and no state when no state can be shown.
    fn detail(&mut self, question: &Question, library: &Library) -> Option<Value> {
        fn hidden(why: Hidden) -> Option<Value> {
            Some(json!({"trouble": trouble(why)}))
        }
        let scope = match &self.scope {
            Ok(scope) => scope,
            Err(reason) => return hidden(Hidden::Scope(reason)),
        };
        scope.get(&question.server)?;
        let known = match self.source.view() {
            Ok(view) => detail(&view, scope, library, question, unix_now()),
            Err(trouble) => {
                let read = self.source.progress();
                return hidden(Hidden::Record { trouble, read });
            }
        };
        let (mut answer, needs) = known?;
        match needs.fill(&mut answer, |from, to| self.source.lines(from, to)) {
            Ok(()) => Some(answer),
            // A line is another one than before. The source reads the whole record again.
            Err(trouble) => hidden(Hidden::Record {
                trouble: &trouble,
                read: self.source.progress(),
            }),
        }
    }

    /// The detail of a fix, by the same rules. From here on, the gateway is asked about it for some time.
    fn fix(&mut self, id: &str, library: &Library) -> Option<Value> {
        fn hidden(why: Hidden) -> Option<Value> {
            Some(json!({"trouble": trouble(why)}))
        }
        let scope = match &self.scope {
            Ok(scope) => scope,
            Err(reason) => return hidden(Hidden::Scope(reason)),
        };
        let (known, is_asked) = match self.source.view() {
            Ok(view) => (
                fixes::detail(&view, scope, library, &self.live, id, unix_now()),
                fixes::is_asked(&view, id),
            ),
            Err(trouble) => {
                let read = self.source.progress();
                return hidden(Hidden::Record { trouble, read });
            }
        };
        let (mut answer, needs) = known?;
        if is_asked {
            let new = self.watched.iter().all(|(watched, _)| watched != id);
            self.watched.retain(|(watched, _)| watched != id);
            self.watched.insert(0, (id.to_string(), Instant::now()));
            self.watched.truncate(MOST_WATCHED);
            // The next list tells the thread that asks.
            self.due |= new;
        }
        match needs.fill(&mut answer, |from, to| self.source.lines(from, to)) {
            Ok(()) => Some(answer),
            // A line is another one than before. The source reads the whole record again.
            Err(trouble) => hidden(Hidden::Record {
                trouble: &trouble,
                read: self.source.progress(),
            }),
        }
    }

    fn list(&mut self, follow: &Follow, library: &Library) -> List {
        forget(&mut self.watched, &self.live, Instant::now());
        let scope = match &self.scope {
            Ok(scope) => scope,
            Err(reason) => return hidden(None, Hidden::Scope(reason)),
        };
        let view = match self.source.view() {
            Ok(view) => view,
            Err(trouble) => {
                let read = self.source.progress();
                return hidden(Some(scope), Hidden::Record { trouble, read });
            }
        };
        let open: Vec<String> = view
            .fold
            .runs()
            .iter()
            .rev()
            .filter(|run| run.phase == Phase::Started)
            .map(|run| run.id.clone())
            .collect();
        let mut live = self.live.clone();
        // The end line can be in the record before the next question.
        live.run.take_if(|run| !open.contains(&run.id));
        let watched: Vec<String> = self.watched.iter().map(|(id, _)| id.clone()).collect();
        let now = unix_now();
        let plans = fixes::questions(&view, &watched, now);
        let new = Open { runs: open, plans };
        let old = std::mem::replace(&mut *lock(&follow.open), new.clone());
        if old.plans != new.plans {
            // A word that still waits there is enough.
            let _ = follow.changed.try_send(());
        }
        shown(&view, scope, library, &live, now)
    }
}

/// Removes the fixes that no page has open any more. A fix that the record calls kept stays while the
/// gateway says something else, because without the question the list calls it kept again.
fn forget(watched: &mut Vec<(String, Instant)>, live: &Live, now: Instant) {
    let is_undone = |id: &str| match live.plans.get(id) {
        Some((about, Some(says))) => about.why == Why::Kept && *says != Says::Applied,
        _ => false,
    };
    watched.retain(|(id, asked)| now.duration_since(*asked) < WATCHED || is_undone(id));
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::channel;

    use super::*;

    fn list(rows: &[(&str, u64)]) -> List {
        List {
            names: rows.iter().map(|(name, _)| name.to_string()).collect(),
            shared: json!({"whole": true}),
            servers: rows
                .iter()
                .map(|(name, n)| (name.to_string(), json!({"name": name, "n": n})))
                .collect(),
        }
    }

    fn version(answer: &Value) -> &str {
        answer["version"].as_str().unwrap()
    }

    fn names(answer: &Value) -> Vec<&str> {
        let servers = answer["servers"].as_array().unwrap().iter();
        servers.map(|row| row["name"].as_str().unwrap()).collect()
    }

    /// A kept fix that the gateway undid is kept again in the list, 2 minutes after its page is closed. Or the
    /// gateway is asked about every fix that was ever open.
    #[test]
    fn only_an_undo_without_a_line_is_asked_about_after_the_page_is_closed() {
        let says = |why, says| (About { why, line: 1 }, Some(says));
        let plans = [
            ("undone", says(Why::Kept, Says::Reversed)),
            ("kept", says(Why::Kept, Says::Applied)),
            ("waits", says(Why::Waits, Says::Pending)),
            ("silent", (says(Why::Kept, Says::Applied).0, None)),
        ];
        let ids = plans.map(|(id, _)| id);
        let live = Live {
            plans: plans.map(|(id, says)| (id.to_string(), says)).into(),
            ..Live::default()
        };
        let opened = Instant::now();
        let mut watched = ids.map(|id| (id.to_string(), opened)).to_vec();
        for (later, left) in [(WATCHED / 2, &ids[..]), (WATCHED, &ids[..1])] {
            forget(&mut watched, &live, opened + later);
            assert!(watched.iter().map(|(id, _)| id).eq(left), "{later:?}");
        }
    }

    /// A change is not sent, or is sent for other servers.
    #[test]
    fn a_page_gets_what_changed_since_its_version() {
        let follow = Follow::of("a", list(&[("x", 1), ("y", 1), ("z", 1)]));
        let first = follow.all();
        assert_eq!(
            (names(&first), &first["all"]),
            (vec!["x", "y", "z"], &json!(true))
        );
        let now = |since: &str| {
            follow
                .wait(since, Duration::from_secs(30), || true)
                .unwrap()
        };
        // Each step is there before the question, so a wait of 30 seconds is a fault that shows.
        type Rows = &'static [(&'static str, u64)];
        let steps: [(Rows, &[&str]); 5] = [
            (&[("x", 1), ("y", 2), ("z", 1)], &["y"]),
            (&[("x", 1), ("y", 2)], &[]),
            (&[("y", 2), ("x", 1)], &[]),
            (&[("y", 2), ("x", 1), ("z", 1)], &["z"]),
            (&[("y", 3), ("x", 3), ("z", 1)], &["x", "y"]),
        ];
        let from = Instant::now();
        let mut since = version(&first).to_string();
        for (rows, changed) in steps {
            follow.publish(list(rows));
            let answer = now(&since);
            assert_eq!(names(&answer), changed, "{rows:?}");
            assert_eq!(answer["all"], false);
            let all: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
            assert_eq!(answer["names"], json!(all));
            since = version(&answer).to_string();
        }
        assert_eq!(names(&now(version(&first))), ["x", "y", "z"]);
        // Versions of another start, of the future and of no form.
        for other in ["b-3", "a-99", "a-", "a", "a-stopped"] {
            let answer = now(other);
            assert_eq!(
                (names(&answer).len(), &answer["all"]),
                (3, &json!(true)),
                "{other}"
            );
        }
        assert!(from.elapsed() < Duration::from_secs(20));
    }

    /// A wait sleeps through a change or the end of the session, or never ends.
    #[test]
    fn a_wait_ends_with_news_with_the_session_and_with_its_limit() {
        let follow = Follow::of("a", list(&[("x", 1)]));
        let since = version(&follow.all()).to_string();
        let same = follow
            .wait(&since, Duration::from_millis(50), || true)
            .unwrap();
        assert_eq!((version(&same), names(&same)), (since.as_str(), vec![]));

        // Each turn: what happens while the request waits, and what it answers.
        let over = AtomicBool::new(false);
        let news = |follow: &Follow| follow.publish(list(&[("x", 2)]));
        let end = |follow: &Follow| {
            over.store(true, Ordering::SeqCst);
            follow.wake();
        };
        let turns = [(&news as &dyn Fn(&Follow), Some(vec!["x"])), (&end, None)];
        for (happens, wanted) in turns {
            let since = version(&follow.all()).to_string();
            let (looks, looked) = channel();
            let from = Instant::now();
            thread::scope(|scope| {
                let waits = scope.spawn(|| {
                    let alive = || {
                        let _ = looks.send(());
                        !over.load(Ordering::SeqCst)
                    };
                    follow.wait(&since, Duration::from_secs(60), alive)
                });
                // It looks at the session with the lock and gives the lock back only in its wait.
                looked.recv().unwrap();
                happens(&follow);
                let answer = waits.join().unwrap();
                assert_eq!(answer.as_ref().map(names), wanted);
            });
            // Less than `ROUND`, after which it looks again in any case.
            assert!(
                from.elapsed() < Duration::from_secs(4),
                "{:?}",
                from.elapsed()
            );
        }
    }

    /// A request for a detail hangs, or more questions wait than the channel has places.
    #[test]
    fn a_question_without_an_answer_ends() {
        let (follow, asked, _changes) = Follow::new();
        let question = Ask::Record(None);
        for _ in 0..QUESTIONS {
            assert_eq!(follow.ask(question.clone(), Duration::from_millis(5)), None);
        }
        // There is no place, so it does not wait.
        let long = Duration::from_secs(60 * 60);
        assert_eq!(follow.ask(question.clone(), long), None);
        assert_eq!(asked.try_iter().count(), QUESTIONS);
        drop(asked);
        assert_eq!(follow.ask(question, long), None);
    }

    /// The thread died, and the page goes on with its last list.
    #[test]
    fn a_list_that_nobody_looks_after_is_not_shown() {
        let follow = Follow::of("a", list(&[("x", 1)]));
        let since = version(&follow.all()).to_string();
        let Some(long_ago) = Instant::now().checked_sub(DEAD + Duration::from_secs(1)) else {
            // The clock of this machine began a moment ago.
            return;
        };
        lock(&follow.snapshot).looked = long_ago;
        let answer = follow
            .wait(&since, Duration::from_secs(9), || true)
            .unwrap();
        assert_eq!(
            (&answer["trouble"], names(&answer)),
            (&json!({"kind": "stopped"}), vec![])
        );
        // The page asks with that version, and gets the list when the thread is back.
        let since = version(&answer).to_string();
        follow.still_looks();
        let answer = follow
            .wait(&since, Duration::from_secs(9), || true)
            .unwrap();
        assert_eq!(names(&answer), ["x"]);
    }
}
