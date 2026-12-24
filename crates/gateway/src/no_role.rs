//! The refused requests of the callers without a role: which of them get a record line, and the
//! counts of the others and of the closed connections.
//!
//! Every local user can connect to the socket, and a record line can never be removed. So the lines
//! of these requests have a limit over time. The first request of a user gets a line and opens a
//! window. The later ones in the window are counted, and one line with the count ends the window and
//! opens the next one. At most [`MAX_USERS`] users have a window at a time. The requests of all
//! other users go into one shared count. So all of them together get at most `MAX_USERS + 1` lines
//! in one window length, whatever the number of accounts.
//!
//! The shared count also takes the connections that the gateway closed for lack of a place, when
//! their user has no role or the gateway did not read the role.
//!
//! This file holds no record and no thread: `main.rs` writes the lines, and gives the time.

use std::fmt;
use std::time::{Duration, Instant};

use crate::Caller;

/// The time between two lines of one user.
pub const WINDOW: Duration = Duration::from_secs(60);
/// The most users with a window of their own at a time.
pub const MAX_USERS: usize = 4;

/// What to do with one refused request.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// Write its line.
    Write,
    /// Write nothing: the request is in a count.
    Counted,
}

/// The requests of one window that have no line of their own, in the shared count with the closed
/// connections.
#[derive(Debug, Clone)]
pub struct Count {
    /// The user, or `None` for the shared count.
    pub caller: Option<Caller>,
    pub counted: u64,
}

impl Count {
    /// The user id, or `None` for the shared count.
    pub fn uid(&self) -> Option<u32> {
        self.caller.as_ref().map(|caller| caller.uid)
    }
}

impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let counted = self.counted;
        match self.uid() {
            Some(uid) => write!(
                f,
                "{counted} refused requests of uid {uid}, which has no role"
            ),
            None => write!(
                f,
                "{counted} refused requests and closed connections of other users without a role, \
                 or whose role was not read"
            ),
        }
    }
}

struct Window {
    count: Count,
    end: Instant,
}

/// The open windows.
pub struct Refusals {
    length: Duration,
    /// At most [`MAX_USERS`] windows of a user, and the shared one.
    windows: Vec<Window>,
}

impl Refusals {
    /// No window, with this window length.
    pub fn new(length: Duration) -> Refusals {
        Refusals {
            length,
            windows: Vec::new(),
        }
    }

    /// Takes one refused request of `caller`. It opens the window of the user while a place is
    /// free. A window whose end has passed still counts: only [`Refusals::due`] ends it.
    pub fn refuse(&mut self, caller: &Caller, now: Instant) -> Answer {
        if let Some(window) = self.window(Some(caller.uid)) {
            window.count.counted += 1;
            return Answer::Counted;
        }
        let users = self.windows.iter().filter(|w| w.count.caller.is_some());
        if users.count() < MAX_USERS {
            self.open(Some(caller.clone()), 0, now);
            return Answer::Write;
        }
        self.share(1, now);
        Answer::Counted
    }

    /// Adds refused requests or closed connections to the shared count. It opens the shared window
    /// when there is none.
    pub fn share(&mut self, counted: u64, now: Instant) {
        if counted == 0 {
            return;
        }
        match self.window(None) {
            Some(shared) => shared.count.counted += counted,
            None => self.open(None, counted, now),
        }
    }

    /// Counts the first request of the user's window, whose line could not be written.
    pub fn not_written(&mut self, uid: u32) {
        if let Some(window) = self.window(Some(uid)) {
            window.count.counted += 1;
        }
    }

    /// Removes each window that ended by `now` with nothing counted, and gives the counts of the
    /// other ended ones. Call [`Refusals::written`] or [`Refusals::failed`] for each.
    pub fn due(&mut self, now: Instant) -> Vec<Count> {
        self.windows
            .retain(|window| window.end > now || window.count.counted > 0);
        let ended = self.windows.iter().filter(|window| window.end <= now);
        ended.map(|window| window.count.clone()).collect()
    }

    /// Every count above 0, for the stop.
    pub fn all(&self) -> Vec<Count> {
        let counts = self.windows.iter().map(|window| &window.count);
        counts.filter(|count| count.counted > 0).cloned().collect()
    }

    /// The line of this count is in the record: it opens the next window.
    pub fn written(&mut self, uid: Option<u32>, now: Instant) {
        let end = now + self.length;
        if let Some(window) = self.window(uid) {
            window.count.counted = 0;
            window.end = end;
        }
    }

    /// The line of this count could not be written: the count goes on for one more window.
    pub fn failed(&mut self, uid: Option<u32>, now: Instant) {
        let end = now + self.length;
        if let Some(window) = self.window(uid) {
            window.end = end;
        }
    }

    /// The earliest end of a window.
    pub fn next_end(&self) -> Option<Instant> {
        self.windows.iter().map(|window| window.end).min()
    }

    /// How long the thread of the counts can wait from `now` on: to the next end of a window, or for
    /// one window length when none is open. So it takes the number of closed connections in time.
    pub fn wait(&self, now: Instant) -> Duration {
        self.next_end()
            .map_or(self.length, |end| end.saturating_duration_since(now))
    }

    /// The window of this user, or the shared one for `None`.
    fn window(&mut self, uid: Option<u32>) -> Option<&mut Window> {
        self.windows
            .iter_mut()
            .find(|window| window.count.uid() == uid)
    }

    fn open(&mut self, caller: Option<Caller>, counted: u64, now: Instant) {
        self.windows.push(Window {
            count: Count { caller, counted },
            end: now + self.length,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn caller(uid: u32) -> Caller {
        Caller {
            uid,
            user: None,
            role: None,
        }
    }

    /// The user id and the number of each count.
    fn numbers(counts: &[Count]) -> Vec<(Option<u32>, u64)> {
        counts.iter().map(|c| (c.uid(), c.counted)).collect()
    }

    /// Ends the windows as the gateway does when each write works, and gives the counts.
    fn write_due(refusals: &mut Refusals, now: Instant) -> Vec<Count> {
        let counts = refusals.due(now);
        for count in &counts {
            refusals.written(count.uid(), now);
        }
        counts
    }

    #[test]
    fn the_first_request_writes_and_the_others_count() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        assert_eq!(refusals.refuse(&caller(1), start), Answer::Write);
        for _ in 1..1000 {
            assert_eq!(refusals.refuse(&caller(1), start), Answer::Counted);
        }
        assert_eq!(refusals.next_end(), Some(start + WINDOW));
        assert!(refusals.due(start + WINDOW - SECOND).is_empty());
        assert_eq!(numbers(&refusals.all()), [(Some(1), 999)]);
        assert_eq!(numbers(&refusals.due(start + WINDOW)), [(Some(1), 999)]);
    }

    #[test]
    fn a_user_has_one_line_a_minute() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        let mut lines = Vec::new();
        let (mut requests, mut own, mut counted) = (0, 0, 0);
        for second in 0..600 {
            let now = start + SECOND * second;
            for count in write_due(&mut refusals, now) {
                lines.push(now);
                counted += count.counted;
            }
            for _ in 0..3 {
                requests += 1;
                if refusals.refuse(&caller(1), now) == Answer::Write {
                    lines.push(now);
                    own += 1;
                }
            }
        }
        let open: u64 = refusals.all().iter().map(|count| count.counted).sum();
        assert_eq!(own + counted + open, requests);
        assert_eq!(lines.len(), 10);
        for pair in lines.windows(2) {
            assert!(pair[1] - pair[0] >= WINDOW, "{:?}", pair[1] - pair[0]);
        }
    }

    #[test]
    fn many_users_share_one_count() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        let written = (0..1000)
            .filter(|&uid| refusals.refuse(&caller(uid), start) == Answer::Write)
            .count();
        assert_eq!(written, MAX_USERS);
        assert_eq!(numbers(&refusals.all()), [(None, 996)]);
        assert_eq!(refusals.windows.len(), MAX_USERS + 1);

        let mut refusals = Refusals::new(WINDOW);
        for minute in 0..10 {
            let mut lines = 0;
            for second in 0..60 {
                let now = start + SECOND * (minute * 60 + second);
                lines += write_due(&mut refusals, now).len();
                // New accounts in each second.
                for uid in 0..100 {
                    let uid = (minute * 60 + second) * 100 + uid;
                    if refusals.refuse(&caller(uid), now) == Answer::Write {
                        lines += 1;
                    }
                }
                assert!(refusals.windows.len() <= MAX_USERS + 1);
            }
            assert!(lines <= MAX_USERS + 1, "{lines} lines in minute {minute}");
        }
    }

    #[test]
    fn a_quiet_window_frees_its_place() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        for uid in 0..4 {
            assert_eq!(refusals.refuse(&caller(uid), start), Answer::Write);
        }
        // Only `due` ends a window, so until then the place is taken.
        let end = start + WINDOW;
        assert_eq!(refusals.refuse(&caller(4), end), Answer::Counted);
        assert!(refusals.due(end).is_empty());
        assert_eq!(
            numbers(&write_due(&mut refusals, end + WINDOW)),
            [(None, 1)]
        );
        assert!(refusals.due(end + WINDOW * 2).is_empty());
        assert_eq!(refusals.next_end(), None);
        assert_eq!(refusals.refuse(&caller(4), end + WINDOW * 2), Answer::Write);
    }

    #[test]
    fn a_failed_line_keeps_its_count() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        assert_eq!(refusals.refuse(&caller(1), start), Answer::Write);
        refusals.not_written(1);
        assert_eq!(refusals.refuse(&caller(1), start), Answer::Counted);
        let first = start + WINDOW;
        assert_eq!(numbers(&refusals.due(first)), [(Some(1), 2)]);
        refusals.failed(Some(1), first);
        assert_eq!(refusals.next_end(), Some(first + WINDOW));
        assert!(refusals.due(first + WINDOW - SECOND).is_empty());
        assert_eq!(numbers(&refusals.due(first + WINDOW)), [(Some(1), 2)]);
        refusals.written(Some(1), first + WINDOW);
        assert!(refusals.all().is_empty());
    }

    #[test]
    fn closed_connections_go_into_the_shared_count() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        refusals.share(0, start);
        assert_eq!(refusals.next_end(), None);
        assert_eq!(refusals.wait(start), WINDOW);

        // They open the shared window, and take no window of a user.
        refusals.share(3, start);
        let first = start + WINDOW;
        assert_eq!(refusals.next_end(), Some(first));
        assert_eq!(refusals.wait(start + SECOND), WINDOW - SECOND);
        assert_eq!(refusals.wait(first + SECOND), Duration::ZERO);
        for uid in 0..4 {
            assert_eq!(refusals.refuse(&caller(uid), start), Answer::Write);
        }
        // They add to an open window, together with requests.
        assert_eq!(refusals.refuse(&caller(4), start), Answer::Counted);
        refusals.share(5, start + SECOND);
        assert_eq!(numbers(&refusals.due(first)), [(None, 9)]);

        // A failed write keeps them for one more window.
        refusals.failed(None, first);
        refusals.share(1, first);
        assert!(refusals.due(first + WINDOW - SECOND).is_empty());
        let counts = write_due(&mut refusals, first + WINDOW);
        assert_eq!(numbers(&counts), [(None, 10)]);
        assert!(refusals.all().is_empty());
        assert_eq!(
            counts[0].to_string(),
            "10 refused requests and closed connections of other users without a role, or whose role \
             was not read"
        );
    }

    #[test]
    fn closed_connections_add_no_lines() {
        let mut refusals = Refusals::new(WINDOW);
        let start = Instant::now();
        let (mut shared, mut counted) = (0, 0);
        for second in 0..600 {
            let now = start + SECOND * second;
            for count in write_due(&mut refusals, now) {
                if count.uid().is_none() {
                    shared += 1;
                    counted += count.counted;
                }
            }
            for uid in 0..10 {
                refusals.refuse(&caller(uid), now);
            }
            refusals.share(7, now);
        }
        // One line at the end of each window but the last, which is still open.
        assert_eq!(shared, 9);
        let open = refusals.all().into_iter().find(|c| c.uid().is_none());
        assert_eq!(counted + open.unwrap().counted, 600 * (6 + 7));
    }
}
