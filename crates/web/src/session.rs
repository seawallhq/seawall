//! The one-time code and the session of the page: who may ask for data, and until when.
//!
//! Plain state: the caller gives the time and holds the lock. The program keeps only the SHA-256 of
//! the code and of the key, so its memory does not hold what a request has to show.

use std::time::Duration;

use nix::time::{ClockId, clock_gettime};
use sha2::{Digest, Sha256};

/// How long a code can be used.
const CODE_LIFE: Duration = Duration::from_secs(2 * 60);
/// How long a session lives after the last action of the person.
const IDLE_LIFE: Duration = Duration::from_secs(8 * 60 * 60);
/// How long a session lives in any case.
const SESSION_LIFE: Duration = Duration::from_secs(12 * 60 * 60);

/// The clock of the session. Nobody can set it, and it also runs while the machine sleeps, which
/// `std::time::Instant` does not promise.
#[cfg(target_os = "linux")]
const CLOCK: ClockId = ClockId::CLOCK_BOOTTIME;
#[cfg(not(target_os = "linux"))]
const CLOCK: ClockId = ClockId::CLOCK_MONOTONIC;

/// The time now, for the methods of [`Sessions`].
pub(crate) fn now() -> Duration {
    clock_gettime(CLOCK)
        .expect("the system has this clock")
        .into()
}

type Hash = [u8; 32];

fn hash(text: &str) -> Hash {
    Sha256::digest(text).into()
}

/// `N` random bytes as lower-case hex.
fn secret<const N: usize>() -> String {
    rand::random_iter::<u8>()
        .take(N)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug)]
struct Code {
    hash: Hash,
    made: Duration,
    use_count: Uses,
}

/// How often a code was used. The program tells the terminal about the second use, and about no
/// later one.
#[derive(Debug, PartialEq)]
enum Uses {
    None,
    Once,
    More,
}

#[derive(Debug)]
struct Session {
    key: Hash,
    started: Duration,
    last_action: Duration,
}

/// The answer to a code.
#[derive(Debug, PartialEq)]
pub(crate) enum CodeAnswer {
    /// The first use of a code that is not too old, with the key of the new session.
    Key(String),
    No,
    /// The second use of a code. The first one can have been somebody else, so its session is over
    /// and the terminal has to say so.
    UsedTwice,
}

/// The newest code and the one session.
#[derive(Debug, Default)]
pub(crate) struct Sessions {
    code: Option<Code>,
    session: Option<Session>,
}

impl Sessions {
    /// Makes a code. The old code and the session end.
    pub(crate) fn new_code(&mut self, now: Duration) -> String {
        let code = secret::<16>();
        self.session = None;
        self.code = Some(Code {
            hash: hash(&code),
            made: now,
            use_count: Uses::None,
        });
        code
    }

    /// Uses a code. A used code stays known until the next one replaces it, whatever ended its
    /// session, so whoever used it first cannot hide that by ending the session.
    pub(crate) fn use_code(&mut self, code: &str, now: Duration) -> CodeAnswer {
        let Some(known) = self.code.as_mut().filter(|c| c.hash == hash(code)) else {
            return CodeAnswer::No;
        };
        match known.use_count {
            Uses::None if now.saturating_sub(known.made) < CODE_LIFE => {
                known.use_count = Uses::Once;
                let key = secret::<32>();
                self.session = Some(Session {
                    key: hash(&key),
                    started: now,
                    last_action: now,
                });
                CodeAnswer::Key(key)
            }
            Uses::Once => {
                known.use_count = Uses::More;
                self.session = None;
                CodeAnswer::UsedTwice
            }
            Uses::None | Uses::More => CodeAnswer::No,
        }
    }

    /// Whether `key` is the one of the living session. A yes counts as an action of the person.
    pub(crate) fn action(&mut self, key: &str, now: Duration) -> bool {
        let alive = self.alive(key, now);
        if let Some(session) = self.session.as_mut().filter(|_| alive) {
            session.last_action = now;
        }
        alive
    }

    /// Whether `key` is the one of the living session, for a request that the page sends by itself.
    pub(crate) fn alive(&mut self, key: &str, now: Duration) -> bool {
        let Some(session) = self.session.as_ref().filter(|s| s.key == hash(key)) else {
            return false;
        };
        if now.saturating_sub(session.last_action) >= IDLE_LIFE
            || now.saturating_sub(session.started) >= SESSION_LIFE
        {
            self.session = None;
            return false;
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn last_action(&self) -> Option<Duration> {
        self.session.as_ref().map(|s| s.last_action)
    }

    /// Ends the session of `key`. A session that began in the meantime stays.
    pub(crate) fn end(&mut self, key: &str) {
        self.session.take_if(|s| s.key == hash(key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3600;

    fn at(seconds: u64) -> Duration {
        Duration::from_secs(1_000_000 + seconds)
    }

    /// A session that began at 0, with its code and its key.
    fn begun() -> (Sessions, String, String) {
        let mut s = Sessions::default();
        let code = s.new_code(at(0));
        assert_eq!(code.len(), 32);
        let CodeAnswer::Key(key) = s.use_code(&code, at(0)) else {
            panic!("the first use gave no key");
        };
        assert_eq!(key.len(), 64);
        assert!(s.action(&key, at(0)));
        (s, code, key)
    }

    #[test]
    fn a_code_works_once_and_for_two_minutes() {
        let mut s = Sessions::default();
        assert_eq!(s.use_code("", at(0)), CodeAnswer::No);
        let code = s.new_code(at(0));
        assert_eq!(s.use_code("", at(1)), CodeAnswer::No);
        assert_eq!(s.use_code(&code.to_uppercase(), at(1)), CodeAnswer::No);
        assert!(matches!(s.use_code(&code, at(119)), CodeAnswer::Key(_)));

        let late = s.new_code(at(0));
        for _ in 0..2 {
            assert_eq!(s.use_code(&late, at(120)), CodeAnswer::No);
        }
        assert_eq!(
            s.use_code(&code, at(120)),
            CodeAnswer::No,
            "a replaced code"
        );
    }

    /// Whoever uses the code first cannot hide it: each way to end the session leaves the second use
    /// to be told, once.
    #[test]
    fn the_second_use_of_a_code_ends_the_session_and_is_told_once() {
        let (mut s, code, key) = begun();
        assert_eq!(s.use_code(&code, at(1)), CodeAnswer::UsedTwice);
        assert!(!s.action(&key, at(1)));
        assert_eq!(s.use_code(&code, at(2)), CodeAnswer::No);

        let (mut s, code, key) = begun();
        s.end(&key);
        assert_eq!(s.use_code(&code, at(1)), CodeAnswer::UsedTwice);
        assert_eq!(s.use_code(&code, at(1)), CodeAnswer::No);

        let (mut s, code, key) = begun();
        assert!(!s.action(&key, at(8 * HOUR)));
        assert_eq!(s.use_code(&code, at(8 * HOUR)), CodeAnswer::UsedTwice);
    }

    #[test]
    fn a_session_ends() {
        let (mut s, _, key) = begun();
        assert!(!s.action("", at(1)));
        assert!(s.action(&key, at(8 * HOUR - 1)), "an action before 8 hours");
        assert!(
            !s.action(&key, at(16 * HOUR - 1)),
            "8 hours without an action"
        );
        assert!(!s.action(&key, at(1)), "an ended session stays ended");

        let (mut s, _, key) = begun();
        for hour in 1..12 {
            assert!(s.action(&key, at(hour * HOUR)), "{hour}");
        }
        assert!(!s.action(&key, at(12 * HOUR)), "12 hours with actions");

        let (mut s, _, key) = begun();
        assert!(!s.alive("", at(1)));
        for hour in 1..8 {
            assert!(s.alive(&key, at(hour * HOUR)), "{hour}");
        }
        assert!(!s.alive(&key, at(8 * HOUR)), "a wait is no action");
        assert!(!s.action(&key, at(1)), "a wait found the session ended");

        let (mut s, code, key) = begun();
        s.new_code(at(1));
        assert!(!s.action(&key, at(1)), "a new code");
        assert_eq!(s.use_code(&code, at(1)), CodeAnswer::No, "the old code");

        let (mut s, _, key) = begun();
        s.end("another key");
        assert!(s.action(&key, at(1)));
        s.end(&key);
        assert!(!s.action(&key, at(1)), "the end");
    }
}
