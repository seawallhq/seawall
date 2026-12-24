//! The messages of the gateway on standard error, which a slow standard error must not hold up.
//!
//! A write to a full pipe blocks until its reader reads again. The callers here can hold a lock, can
//! have an outcome to write to the record, or are the accept loop and the threads of the
//! connections, which would keep out other connections. So one thread prints the messages, and a
//! caller only puts its message into a short queue. A message that finds the queue full is lost. The
//! next one that gets a place names the number of the lost ones. A standard error that cannot be
//! written, such as a pipe with no reader, loses its messages with no number.
//!
//! The text of a panic goes the same way. A panic waits for a place in a full queue and then for the
//! print, because the process can end right after it. Both together take at most [`LOG_WAIT`],
//! because it still holds the locks of its thread.

use std::fmt::Display;
use std::io::{self, Write};
use std::panic;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::LOG_WAIT;

/// The most messages that wait for the thread.
const QUEUE: usize = 64;

/// The log of this process.
static LOG: OnceLock<Log> = OnceLock::new();

struct Message {
    /// The number of messages that were lost just before this one.
    lost: u64,
    text: String,
}

impl Message {
    fn lines(&self) -> String {
        let text = format!("seawall-gatewayd: {}\n", self.text);
        match self.lost {
            0 => text,
            lost => format!("seawall-gatewayd: messages lost before the next one: {lost}\n{text}"),
        }
    }
}

#[derive(Default)]
struct State {
    /// The messages in the queue, and the one that the thread prints.
    waiting: usize,
    /// The messages that were lost since the last one that got a place.
    lost: u64,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    printed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Log {
    queue: SyncSender<Message>,
    shared: Arc<Shared>,
}

impl Log {
    /// Starts the thread that prints to `out`. It never holds the lock while it prints.
    fn start(mut out: impl Write + Send + 'static) -> io::Result<Log> {
        let (queue, messages) = mpsc::sync_channel::<Message>(QUEUE);
        let shared = Arc::new(Shared::default());
        let printer = Arc::clone(&shared);
        thread::Builder::new().spawn(move || {
            for message in messages {
                let _ = out.write_all(message.lines().as_bytes());
                printer.lock().waiting -= 1;
                printer.printed.notify_all();
            }
        })?;
        Ok(Log { queue, shared })
    }

    fn send(&self, text: String) {
        let mut state = self.shared.lock();
        if self.put(&mut state, text).is_err() {
            state.lost += 1;
        }
    }

    /// Puts the text into the queue, or gives it back when there is no place.
    fn put(&self, state: &mut State, text: String) -> Result<(), String> {
        let lost = state.lost;
        match self.queue.try_send(Message { lost, text }) {
            Ok(()) => {
                state.waiting += 1;
                state.lost = 0;
                Ok(())
            }
            Err(TrySendError::Full(message) | TrySendError::Disconnected(message)) => {
                Err(message.text)
            }
        }
    }

    /// Waits for a place in the queue, and then until every message is printed, both together not
    /// longer than `limit`. It says whether they are. Without a place in that time, the text is lost.
    fn send_and_wait(&self, mut text: String, limit: Duration) -> bool {
        let start = Instant::now();
        let mut state = self.shared.lock();
        while let Err(back) = self.put(&mut state, text) {
            let left = limit.saturating_sub(start.elapsed());
            if left.is_zero() {
                state.lost += 1;
                return false;
            }
            text = back;
            let waited = self.shared.printed.wait_timeout(state, left);
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
        drop(state);
        self.wait(limit.saturating_sub(start.elapsed()))
    }

    fn wait(&self, limit: Duration) -> bool {
        let printed = &self.shared.printed;
        let waited =
            printed.wait_timeout_while(self.shared.lock(), limit, |state| state.waiting > 0);
        waited.unwrap_or_else(PoisonError::into_inner).0.waiting == 0
    }
}

/// Starts the thread of the log, and sends the text of each panic to it. The thread gets the signal
/// mask of the caller.
pub fn start() -> io::Result<()> {
    start_thread()?;
    panic::set_hook(Box::new(|info| {
        if let Some(log) = LOG.get() {
            log.send_and_wait(info.to_string(), LOG_WAIT);
        }
    }));
    Ok(())
}

fn start_thread() -> io::Result<()> {
    if LOG.get().is_none() {
        // When two callers start one at the same time, the thread of the second ends at once.
        let _ = LOG.set(Log::start(io::stderr())?);
    }
    Ok(())
}

/// Prints the message without ever waiting for standard error. Only when the thread of the log
/// cannot start does the caller print it itself, and that ends the start of the gateway.
pub fn error(message: impl Display) {
    // The error of a failed start is the empty `LOG`. This start leaves the panic hook alone, because
    // in a unit test it is the one of the test harness.
    let _ = start_thread();
    match LOG.get() {
        Some(log) => log.send(message.to_string()),
        None => {
            let _ = writeln!(io::stderr(), "seawall-gatewayd: {message}");
        }
    }
}

/// Waits until every message is printed, but not longer than `limit`. It says whether they are.
pub fn wait(limit: Duration) -> bool {
    LOG.get().is_none_or(|log| log.wait(limit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender};

    const LONG: Duration = Duration::from_secs(10);

    /// Tells the test about each write, then blocks until the test lets it go on.
    struct Stalled {
        arrived: Sender<()>,
        go_on: Receiver<()>,
        text: Arc<Mutex<String>>,
    }

    impl Write for Stalled {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let _ = self.arrived.send(());
            // An error means that the test let every write go on.
            let _ = self.go_on.recv();
            let text = std::str::from_utf8(bytes).unwrap();
            self.text.lock().unwrap().push_str(text);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_full_queue_loses_messages_and_names_their_number() {
        let (arrived, arrivals) = mpsc::channel();
        let (go, go_on) = mpsc::channel();
        let text = Arc::new(Mutex::new(String::new()));
        let log = Log::start(Stalled {
            arrived,
            go_on,
            text: Arc::clone(&text),
        })
        .unwrap();
        log.send("0".into());
        // The thread holds the first message, so the queue has all its places.
        arrivals.recv_timeout(LONG).unwrap();
        for i in 1..=QUEUE + 3 {
            log.send(i.to_string());
        }
        assert!(!log.wait(Duration::from_millis(10)));
        // No place comes within this limit.
        assert!(!log.send_and_wait("a lost panic".into(), Duration::from_millis(10)));
        // The output goes on while the text of this panic waits for a place. When the pause is too
        // short for that on a slow machine, the text finds a place at once.
        let output = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            drop(go);
        });
        assert!(log.send_and_wait("a panic".into(), LONG));
        output.join().unwrap();
        log.send("after".into());
        log.send("last".into());
        assert!(log.wait(LONG));

        let mut expected: Vec<String> = (0..=QUEUE).map(|i| i.to_string()).collect();
        expected.push("messages lost before the next one: 4".into());
        expected.extend(["a panic".into(), "after".into(), "last".into()]);
        let text = text.lock().unwrap();
        let lines: Vec<&str> = text
            .lines()
            .map(|line| line.strip_prefix("seawall-gatewayd: ").unwrap())
            .collect();
        assert_eq!(lines, expected);
    }

    #[test]
    fn a_broken_output_ends_no_wait() {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let log = Log::start(writer).unwrap();
        for i in 0..3 {
            log.send(i.to_string());
        }
        assert!(log.wait(LONG));
    }
}
