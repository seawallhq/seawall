//! Three questions to the gateway: does it answer, is a run still going, and what does it know about a
//! plan.
//!
//! The program only connects, and asks `status` of a run and `plan_show` of a plan. Both change nothing
//! and write no line. Every step has a time limit, because the program must never wait for a gateway
//! that hangs.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
use serde_json::{Value, json};

use crate::list::{Live, Progress, Silence};

/// The pause between two looks at the gateway.
pub(crate) const PAUSE: Duration = Duration::from_secs(5);
/// The time for a connect, and the time that one look waits for an answer.
const LIMIT: Duration = Duration::from_secs(2);
/// The longest answer.
const MOST: usize = 1024 * 1024;
/// So many failed connects in a row mean that the gateway does not answer.
const FAILURES: u32 = 2;
/// After so many looks without its answer, at least 10 minutes, a question is lost.
const PATIENCE: u32 = 120;
/// The looks between a lost question and the next one, about a minute. It doubles with each loss.
const AGAIN: u32 = 12;
/// The most looks between two questions about one run, about an hour.
const RARELY: u32 = 720;
/// The most plans that one look asks about.
const MOST_PLANS: usize = 100;

/// Why the program asks about a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// The record says that it waits for an approval.
    Waits,
    /// The record says that its apply or its undo began, and has no end.
    Started,
    /// The record says that it is kept, and a page has it open.
    Kept,
}

/// What the gateway says about a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Says {
    Pending,
    Running,
    Applied,
    Failed,
    Reversed,
    ReverseFailed,
    Unknown,
    /// It does not have the plan.
    Gone,
}

impl Says {
    /// The answer to `plan_show`, or `None` when it says nothing about this plan.
    fn of(id: &str, answer: &Value) -> Option<Says> {
        if answer["ok"] == false && answer["error"] == "unknown_plan" {
            return Some(Says::Gone);
        }
        if answer["ok"] != true || answer["plan_id"] != id {
            return None;
        }
        Some(match answer["state"].as_str()? {
            "pending" => Says::Pending,
            "running" => Says::Running,
            "applied" => Says::Applied,
            "failed" => Says::Failed,
            "reversed" => Says::Reversed,
            "reverse_failed" => Says::ReverseFailed,
            "unknown" => Says::Unknown,
            _ => return None,
        })
    }

    /// Whether the gateway knows an end of the apply or of the undo.
    pub(crate) fn is_end(self) -> bool {
        !matches!(self, Says::Pending | Says::Running | Says::Gone)
    }

    /// Whether one answer proves nothing. The gateway writes the line of a new plan before it holds the
    /// plan, and it knows an end before the program has read the line of the end.
    fn needs_two(self, why: Why) -> bool {
        self == Says::Gone || (why == Why::Started && self.is_end())
    }
}

/// What the looks so far say about a plan.
#[derive(Debug, Default)]
struct Known {
    /// What counts, or `None` when nobody knows.
    says: Option<Says>,
    /// The answer of the last look, when it needs a second one.
    once: Option<Says>,
    /// Whether the last look had no answer.
    missed: bool,
}

impl Known {
    /// Takes what one look brought. The outer `None` is a look without an answer, and the inner one is an
    /// answer that says nothing about the plan.
    fn take(&mut self, why: Why, answer: Option<Option<Says>>) {
        let once = self.once.take();
        let missed = std::mem::replace(&mut self.missed, answer.is_none());
        match answer {
            None if missed => self.says = None,
            None => {}
            Some(Some(says)) if says.needs_two(why) => {
                self.once = Some(says);
                if once.is_some_and(|once| once.is_end() == says.is_end()) {
                    self.says = Some(says);
                }
            }
            Some(says) => self.says = says,
        }
    }
}

/// The gateway behind one socket, and what the program knows about it.
#[derive(Debug)]
pub(crate) struct Gateway {
    socket: PathBuf,
    limit: Duration,
    /// The last time a connect worked, in Unix seconds.
    answered: Option<u64>,
    failures: u32,
    /// The open runs of the record that the gateway does not call running. They are not asked again.
    over: BTreeSet<String>,
    /// The one question without a whole answer. A question about an ended run costs the gateway a read
    /// of the whole record, which goes on when nobody waits for it. So a slow question is not asked
    /// again: a later look reads its answer.
    question: Option<Question>,
    /// The runs whose question was lost.
    lost: BTreeMap<String, Lost>,
    /// The plans of the last look.
    plans: BTreeMap<String, Known>,
    /// It moves with each change of what counts about a plan.
    changes: u64,
}

/// A question that the gateway has, and what came of the answer.
#[derive(Debug)]
struct Question {
    id: String,
    stream: UnixStream,
    line: Vec<u8>,
    /// The looks that ended without the whole answer.
    looks: u32,
}

#[derive(Debug, Default)]
struct Lost {
    times: u32,
    /// The looks until the next question.
    left: u32,
}

impl Gateway {
    pub(crate) fn new(socket: PathBuf) -> Gateway {
        Gateway {
            socket,
            limit: LIMIT,
            answered: None,
            failures: 0,
            over: BTreeSet::new(),
            question: None,
            lost: BTreeMap::new(),
            plans: BTreeMap::new(),
            changes: 0,
        }
    }

    /// Looks once, at `now` in Unix seconds. `open` has the runs without an end line, the newest
    /// first, and `plans` the plans to ask about, the most important first. Without `may_ask` it only
    /// connects, because the gateway writes a refusal line for a question of a user without a role.
    pub(crate) fn look(
        &mut self,
        open: &[String],
        plans: &[(String, Why)],
        may_ask: bool,
        now: u64,
    ) -> Live {
        let stream = self.connect();
        let answers = self.answers_about(if may_ask { plans } else { &[] }, stream.as_ref().ok());
        if stream.is_err() {
            self.failures += 1;
            let silent = self.failures >= FAILURES;
            // What it said before it went silent is old when it is back.
            if silent && let Some(question) = self.question.take() {
                self.lose(question.id);
            }
            return Live {
                silence: silent.then_some(Silence {
                    since: self.answered,
                }),
                run: None,
                plans: answers,
                changes: self.changes,
            };
        }
        // It closes the connection before it opens one for a run: a user has only four.
        drop(stream);
        self.failures = 0;
        self.answered = Some(now);
        self.over.retain(|id| open.contains(id));
        self.lost.retain(|id, _| open.contains(id));
        for lost in self.lost.values_mut() {
            lost.left = lost.left.saturating_sub(1);
        }
        let run = self.run(if may_ask { open } else { &[] });
        Live {
            silence: None,
            run,
            plans: answers,
            changes: self.changes,
        }
    }

    /// What counts about these plans after one more look, by plan id. It asks one plan after the other on
    /// this one connection, and all of them together have one limit.
    fn answers_about(
        &mut self,
        plans: &[(String, Why)],
        mut stream: Option<&UnixStream>,
    ) -> BTreeMap<String, Says> {
        let end = Instant::now() + self.limit;
        let mut before = std::mem::take(&mut self.plans);
        let counts = |plans: &BTreeMap<String, Known>| -> BTreeMap<String, Says> {
            let known = plans.iter();
            known
                .filter_map(|(id, known)| Some((id.clone(), known.says?)))
                .collect()
        };
        let old = counts(&before);
        for (id, why) in plans.iter().take(MOST_PLANS) {
            let answer = stream.and_then(|stream| show(stream, id, end).ok());
            if answer.is_none() {
                // The connection can still bring the answer to this question, so it takes no other one.
                stream = None;
            }
            let mut known = before.remove(id).unwrap_or_default();
            known.take(*why, answer.map(|answer| Says::of(id, &answer)));
            self.plans.insert(id.clone(), known);
        }
        let new = counts(&self.plans);
        self.changes += u64::from(old != new);
        new
    }

    /// The progress of the first of the open runs that the gateway calls running. It ends when the
    /// answer to a question is not there yet, so there is never a second one.
    fn run(&mut self, open: &[String]) -> Option<Progress> {
        loop {
            let mut question = match self.question.take() {
                Some(question) => question,
                None => {
                    let id = open.iter().find(|id| {
                        let waits = self.lost.get(*id).is_some_and(|lost| lost.left > 0);
                        !waits && !self.over.contains(*id)
                    })?;
                    match self.ask(id) {
                        Ok(question) => question,
                        Err(_) => {
                            self.lose(id.clone());
                            continue;
                        }
                    }
                }
            };
            match question.answer(self.limit) {
                Ok(Some(answer)) => {
                    self.lost.remove(&question.id);
                    let progress = progress(&question.id, &answer);
                    if progress.is_some() {
                        return progress;
                    }
                    self.over.insert(question.id);
                }
                Ok(None) if question.looks < PATIENCE => {
                    question.looks += 1;
                    self.question = Some(question);
                    return None;
                }
                // No answer says nothing. A later look asks again.
                Ok(None) | Err(_) => self.lose(question.id),
            }
        }
    }

    /// Sets the pause before the next question about a run.
    fn lose(&mut self, id: String) {
        let lost = self.lost.entry(id).or_default();
        lost.left = AGAIN.saturating_mul(1 << lost.times.min(8)).min(RARELY);
        lost.times += 1;
    }

    /// Connects without a wait in the system: on Linux, a blocking connect to a listener with a full
    /// queue has no end.
    fn connect(&self) -> io::Result<UnixStream> {
        let end = Instant::now() + self.limit;
        #[cfg(target_os = "linux")]
        let flags = SockFlag::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = SockFlag::empty();
        let stream = socket(AddressFamily::Unix, SockType::Stream, flags, None)?;
        let stream = UnixStream::from(stream);
        stream.set_nonblocking(true)?;
        let address = UnixAddr::new(&self.socket)?;
        loop {
            match connect(stream.as_raw_fd(), &address) {
                Ok(()) => break,
                // The queue is full. It can have a place in a moment.
                Err(Errno::EAGAIN) if Instant::now() < end => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e.into()),
            }
        }
        stream.set_nonblocking(false)?;
        Ok(stream)
    }

    /// Sends the question about a run.
    fn ask(&self, id: &str) -> io::Result<Question> {
        let stream = self.connect()?;
        stream.set_write_timeout(Some(self.limit))?;
        let question = json!({"op": "status", "corr": id});
        (&stream).write_all(format!("{question}\n").as_bytes())?;
        Ok(Question {
            id: id.to_string(),
            stream,
            line: Vec::new(),
            looks: 0,
        })
    }
}

impl Question {
    /// The whole answer, or `None` when it is not there after `limit`.
    fn answer(&mut self, limit: Duration) -> io::Result<Option<Value>> {
        answer(&self.stream, &mut self.line, Instant::now() + limit)
    }
}

/// Reads the rest of an answer into `line`. It gives the whole answer, or `None` when it is not there at
/// `end`.
fn answer(mut stream: &UnixStream, line: &mut Vec<u8>, end: Instant) -> io::Result<Option<Value>> {
    let mut part = [0; 16 * 1024];
    // The end of the line ends the answer. An answer without it was cut.
    while line.last() != Some(&b'\n') {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        // macOS refuses this when the gateway has closed its end. The read then waits for nothing, and
        // the answer can still be there.
        let _ = stream.set_read_timeout(Some(left));
        let read = match stream.read(&mut part) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(None);
            }
            other => other?,
        };
        if read == 0 || line.len() + read > MOST {
            return Err(ErrorKind::InvalidData.into());
        }
        line.extend_from_slice(&part[..read]);
    }
    Ok(Some(serde_json::from_slice(line)?))
}

/// Asks about one plan and waits for the whole answer until `end`.
fn show(mut stream: &UnixStream, id: &str, end: Instant) -> io::Result<Value> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ErrorKind::TimedOut.into());
    }
    stream.set_write_timeout(Some(left))?;
    let question = json!({"op": "plan_show", "plan_id": id});
    stream.write_all(format!("{question}\n").as_bytes())?;
    answer(stream, &mut Vec::new(), end)?.ok_or_else(|| ErrorKind::TimedOut.into())
}

/// The progress in an answer to `status`. Only a run that the gateway calls `running` has one.
fn progress(id: &str, answer: &Value) -> Option<Progress> {
    if answer["ok"] != true || answer["corr"] != id || answer["state"] != "running" {
        return None;
    }
    let targets = answer["targets"].as_array()?;
    let of = |progress: &'static str| targets.iter().filter(move |t| t["progress"] == progress);
    Some(Progress {
        id: id.to_string(),
        begun: targets.len() - of("waiting").count(),
        total: targets.len(),
        checking: of("checking")
            .filter_map(|target| target["target"].as_str())
            .map(str::to_string)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::support::TempDir;

    fn gateway(socket: PathBuf) -> Gateway {
        Gateway {
            limit: Duration::from_millis(300),
            ..Gateway::new(socket)
        }
    }

    fn running(id: &str) -> String {
        json!({"ok": true, "corr": id, "state": "running", "targets": [
            {"target": "web-01", "progress": "done"},
            {"target": "web-02", "progress": "checking"},
            {"target": "web-03", "progress": "waiting"},
        ]})
        .to_string()
    }

    /// The program waits for ever, or shows a check that does not run.
    #[test]
    fn only_a_whole_answer_that_says_running_shows_a_run() {
        let progress = Progress {
            id: "r-1".to_string(),
            begun: 2,
            total: 3,
            checking: vec!["web-02".to_string()],
        };
        let cases: [(&str, Option<String>, bool, bool); 9] = [
            ("running", Some(running("r-1") + "\n"), true, true),
            ("another run", Some(running("r-2") + "\n"), false, false),
            ("cut", Some(running("r-1")), false, false),
            ("no JSON", Some("hello\n".to_string()), false, false),
            ("closed", Some(String::new()), false, false),
            ("hangs", None, false, false),
            (
                "too long",
                Some(running("r-1") + &" ".repeat(MOST) + "\n"),
                false,
                false,
            ),
            (
                "interrupted",
                Some(running("r-1").replace("running", "interrupted") + "\n"),
                false,
                false,
            ),
            (
                "refused",
                Some("{\"ok\":false,\"error\":\"unknown_op\"}\n".to_string()),
                false,
                false,
            ),
        ];
        for (name, answer, shows, asks_again) in cases {
            let dir = TempDir::new();
            let socket = dir.0.join("s");
            let listener = UnixListener::bind(&socket).unwrap();
            let (asked, questions) = std::sync::mpsc::channel();
            // It ends with the test program.
            thread::spawn(move || {
                let mut held = Vec::new();
                for stream in listener.incoming() {
                    let stream = stream.unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    if line.is_empty() {
                        continue;
                    }
                    asked.send(line).unwrap();
                    match &answer {
                        Some(answer) => drop((&stream).write_all(answer.as_bytes())),
                        None => held.push(stream),
                    }
                }
            });
            let mut gateway = gateway(socket);
            let open = ["r-1".to_string()];
            assert_eq!(gateway.look(&open, &[], false, 1).run, None, "{name}");
            assert!(
                questions.try_recv().is_err(),
                "{name}: asked without a role"
            );
            for look in [2, 3] {
                let from = Instant::now();
                let live = gateway.look(&open, &[], true, look);
                assert!(from.elapsed() < Duration::from_secs(20), "{name}");
                assert_eq!(live.run, shows.then(|| progress.clone()), "{name}");
                assert_eq!(live.silence, None, "{name}");
            }
            let questions: Vec<String> = questions.try_iter().collect();
            assert_eq!(questions.len(), if asks_again { 2 } else { 1 }, "{name}");
            assert_eq!(questions[0], "{\"corr\":\"r-1\",\"op\":\"status\"}\n");
        }
    }

    /// Each question about an ended run costs the gateway a read of the whole record. A question that
    /// comes again at each look takes the connections of the person.
    #[test]
    fn a_slow_question_is_asked_once_and_a_lost_one_after_a_growing_pause() {
        let dir = TempDir::new();
        let socket = dir.0.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let (asked, questions) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        // It ends with the test program.
        thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                if line.is_empty() {
                    continue;
                }
                let slow = line.contains("slow");
                asked.send(line).unwrap();
                // Any other question gets a closed connection.
                if slow {
                    let _ = released.recv();
                    let answer = running("slow").replace("running", "interrupted") + "\n";
                    let _ = (&stream).write_all(answer.as_bytes());
                }
            }
        });
        let mut gateway = gateway(socket.clone());
        let looks = |gateway: &mut Gateway, id: &str, times: u64| {
            for look in 0..times {
                let live = gateway.look(&[id.to_string()], &[], true, look);
                assert_eq!((live.run, live.silence), (None, None), "{id}");
            }
        };
        looks(&mut gateway, "slow", 3);
        let open = gateway.question.as_ref().map(|question| question.looks);
        assert_eq!(open, Some(3), "the looks of an open question");
        drop(release);
        // Longer than the first pause, so an answer that is thrown away shows too.
        looks(&mut gateway, "slow", 20);
        assert_eq!(questions.try_iter().count(), 1, "a slow answer");
        // The first question, one after 12 looks and one after 24 more.
        looks(&mut gateway, "closed", 37);
        assert_eq!(questions.try_iter().count(), 3, "a lost answer");

        // A gateway that hangs, and one that ends, each lose the open question.
        let (_other, stream) = UnixStream::pair().unwrap();
        let hangs = |looks| Question {
            id: "hangs".to_string(),
            stream: stream.try_clone().unwrap(),
            line: Vec::new(),
            looks,
        };
        gateway.question = Some(hangs(PATIENCE));
        gateway.look(&["hangs".to_string()], &[], true, 1);
        assert!(gateway.question.is_none(), "it waits for ever");
        gateway.question = Some(hangs(0));
        std::fs::remove_file(&socket).unwrap();
        for look in [2, 3] {
            gateway.look(&["hangs".to_string()], &[], true, look);
        }
        assert!(gateway.question.is_none(), "it outlives the gateway");
    }

    /// What the stand-in gives to one question about a plan.
    enum Reply {
        Says(&'static str),
        Other(&'static str),
        Cut,
        Hangs,
    }

    /// Each row names what the page says about a plan after a bad answer. The two plans are asked on one
    /// connection, `p1` first, and each look has its own replies.
    #[test]
    fn only_a_sure_answer_about_a_plan_counts() {
        use Reply::{Cut, Hangs, Other};
        use Why::{Kept, Started, Waits};
        const GONE: Reply = Other("{\"ok\":false,\"error\":\"unknown_plan\"}");
        const PENDING: Reply = Reply::Says("pending");
        const APPLIED: Reply = Reply::Says("applied");
        const REFUSED: Reply = Other("{\"ok\":false,\"error\":\"unknown_op\"}");
        let waits = Some(Says::Pending);
        type Look = (Vec<Reply>, [Option<Says>; 2]);
        let cases: Vec<(&str, Why, Vec<Look>)> = vec![
            (
                "an answer about another plan",
                Waits,
                vec![(
                    vec![
                        Other("{\"ok\":true,\"plan_id\":\"p2\",\"state\":\"pending\"}"),
                        PENDING,
                    ],
                    [None, waits],
                )],
            ),
            (
                "a refusal keeps an old answer",
                Waits,
                vec![
                    (vec![PENDING, PENDING], [waits, waits]),
                    (vec![REFUSED, PENDING], [None, waits]),
                ],
            ),
            (
                "a state that this version does not know",
                Waits,
                vec![(vec![Reply::Says("declining"), PENDING], [None, waits])],
            ),
            (
                "one look without an answer drops a state, or two keep it",
                Waits,
                vec![
                    (vec![PENDING, PENDING], [waits, waits]),
                    (vec![PENDING, Cut], [waits, waits]),
                    (vec![PENDING, Hangs], [waits, None]),
                    (vec![Hangs], [waits, None]),
                    (vec![Cut], [None, None]),
                ],
            ),
            (
                "a plan that is new for the gateway is gone",
                Waits,
                vec![
                    (vec![GONE, PENDING], [None, waits]),
                    (vec![PENDING, GONE], [waits, waits]),
                    (vec![PENDING, GONE], [waits, Some(Says::Gone)]),
                ],
            ),
            (
                "a line of the end that is on its way is missed",
                Started,
                vec![
                    (
                        vec![Reply::Says("running"), APPLIED],
                        [Some(Says::Running), None],
                    ),
                    (vec![APPLIED, GONE], [Some(Says::Running), None]),
                    (vec![APPLIED, GONE], [Some(Says::Applied), Some(Says::Gone)]),
                ],
            ),
            (
                "an undo that works is not known",
                Kept,
                vec![(vec![APPLIED, GONE], [Some(Says::Applied), None])],
            ),
        ];
        for (name, why, looks) in cases {
            let dir = TempDir::new();
            let socket = dir.0.join("s");
            let listener = UnixListener::bind(&socket).unwrap();
            let (asked, questions) = std::sync::mpsc::channel();
            let (replies, wanted): (Vec<_>, Vec<_>) = looks.into_iter().unzip();
            // It ends with the test program.
            thread::spawn(move || {
                let mut looks = replies.into_iter();
                let mut held = Vec::new();
                for stream in listener.incoming() {
                    let stream = stream.unwrap();
                    let mut replies = None;
                    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                    while let Some(Ok(line)) = lines.next() {
                        let question: Value = serde_json::from_str(&line).unwrap();
                        asked.send(line).unwrap();
                        let replies =
                            replies.get_or_insert_with(|| looks.next().unwrap().into_iter());
                        let answer = match replies.next() {
                            Some(Reply::Says(state)) => {
                                let id = &question["plan_id"];
                                json!({"ok": true, "plan_id": id, "state": state}).to_string()
                            }
                            Some(Reply::Other(answer)) => answer.to_string(),
                            Some(Reply::Cut) => {
                                (&stream).write_all(b"{\"ok\":true,").unwrap();
                                break;
                            }
                            Some(Reply::Hangs) | None => {
                                held.push(stream.try_clone().unwrap());
                                break;
                            }
                        };
                        (&stream)
                            .write_all(format!("{answer}\n").as_bytes())
                            .unwrap();
                    }
                }
            });
            let mut gateway = gateway(socket);
            let plans = ["p1", "p2"].map(|id| (id.to_string(), why));
            assert!(
                gateway.look(&[], &plans, false, 1).plans.is_empty(),
                "{name}"
            );
            assert!(
                questions.try_recv().is_err(),
                "{name}: asked without a role"
            );
            for (look, wanted) in wanted.into_iter().enumerate() {
                let from = Instant::now();
                let live = gateway.look(&[], &plans, true, 2);
                assert!(from.elapsed() < Duration::from_secs(20), "{name}");
                assert_eq!(live.silence, None, "{name}");
                let says = ["p1", "p2"].map(|id| live.plans.get(id).copied());
                assert_eq!(says, wanted, "{name}, look {look}");
            }
            assert_eq!(
                questions.try_recv().unwrap(),
                "{\"op\":\"plan_show\",\"plan_id\":\"p1\"}"
            );
        }
    }

    /// One lost connect raises an alarm, or a stopped gateway raises none.
    #[test]
    fn two_failures_in_a_row_are_silence() {
        let dir = TempDir::new();
        let socket = dir.0.join("s");
        let mut gateway = gateway(socket.clone());
        let silent = |since| Some(Silence { since });
        assert_eq!(gateway.look(&[], &[], true, 10).silence, None);
        assert_eq!(gateway.look(&[], &[], true, 15).silence, silent(None));
        let listener = UnixListener::bind(&socket).unwrap();
        assert_eq!(gateway.look(&[], &[], true, 20).silence, None);
        drop(listener);
        assert_eq!(gateway.look(&[], &[], true, 25).silence, None);
        assert_eq!(gateway.look(&[], &[], true, 30).silence, silent(Some(20)));
        assert_eq!(gateway.look(&[], &[], true, 35).silence, silent(Some(20)));
    }
}
