//! The limits of one call of a reader. A test cannot stop a reader that does not return, so a call
//! over a limit ends the whole test program, after a report with the reader and its input.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::Write;
use std::process;
use std::sync::{Mutex, MutexGuard, Once, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use nix::time::{ClockId, clock_gettime};

use crate::memory::Count;

/// How often the watchdog looks at the calls.
const TICK: Duration = Duration::from_millis(100);

/// The exit code of a test program that ends at a limit.
const EXIT: i32 = 3;

/// The most time and memory of one call.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Processor time of the thread that calls the reader. The load of the machine does not count.
    /// It is compared when the reader returns.
    pub time: Duration,
    /// Time on the clock, for a reader that never returns. A busy machine must not reach it.
    pub wall: Duration,
    /// In bytes, of the thread that calls the reader.
    pub memory: usize,
}

impl Default for Limits {
    /// Far above what a reader needs, so that a slow machine does not fail a good reader.
    fn default() -> Self {
        Self {
            time: Duration::from_secs(30),
            wall: Duration::from_secs(600),
            memory: 256 << 20,
        }
    }
}

struct Call {
    reader: &'static str,
    input: String,
    end: Instant,
}

/// The calls that have not returned, for the watchdog.
static CALLS: Mutex<BTreeMap<u64, Call>> = Mutex::new(BTreeMap::new());

thread_local! {
    /// The key of the call of this thread in [`CALLS`].
    static CURRENT: Cell<u64> = const { Cell::new(0) };
}

fn calls() -> MutexGuard<'static, BTreeMap<u64, Call>> {
    CALLS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Writes the call to the error stream and ends the program. The harness of cargo captures only
/// what the macros print, so the report goes to the stream itself.
fn report(call: &Call, why: &str) -> ! {
    let mut stream = std::io::stderr().lock();
    // The program ends in any case.
    let _ = writeln!(
        stream,
        "\n{} {why}. Its input:\n{}",
        call.reader, call.input
    );
    process::exit(EXIT)
}

/// Ends the program because of the call of this thread.
pub(crate) fn end(why: &str) -> ! {
    match calls().get(&CURRENT.get()) {
        Some(call) => report(call, why),
        None => process::exit(EXIT),
    }
}

fn watch() {
    static START: Once = Once::new();
    START.call_once(|| {
        thread::spawn(|| {
            loop {
                thread::sleep(TICK);
                let now = Instant::now();
                if let Some(call) = calls().values().find(|call| call.end < now) {
                    report(call, "did not return in time");
                }
            }
        });
    });
}

/// A call that the watchdog sees until this is dropped, also when the reader panics.
struct Running(u64);

impl Running {
    fn start(reader: &'static str, input: &str, wall: Duration) -> Self {
        watch();
        let mut calls = calls();
        let key = calls.last_key_value().map_or(0, |(key, _)| key + 1);
        let call = Call {
            reader,
            input: input.to_string(),
            end: Instant::now() + wall,
        };
        calls.insert(key, call);
        CURRENT.set(key);
        Self(key)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        calls().remove(&self.0);
    }
}

/// The processor time that this thread has used.
fn processor_time() -> Duration {
    clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID)
        .expect("the clock of the thread")
        .into()
}

/// Calls the reader within the limits and gives its result. `reader` is its name, and `input` is
/// what the report shows. The reader runs twice, and a second result that differs is a failure.
pub fn read_within<T: PartialEq + Debug>(
    limits: Limits,
    reader: &'static str,
    input: &str,
    call: impl Fn() -> T,
) -> T {
    let once = || {
        let _running = Running::start(reader, input, limits.wall);
        let start = processor_time();
        let result = {
            let _count = Count::start(limits.memory);
            call()
        };
        if processor_time() - start > limits.time {
            end("used too much processor time");
        }
        result
    };
    let first = once();
    assert_eq!(first, once(), "{reader}: two results for one input");
    first
}

/// [`read_within`] with the limits that hold for every reader.
pub fn read<T: PartialEq + Debug>(reader: &'static str, input: &str, call: impl Fn() -> T) -> T {
    read_within(Limits::default(), reader, input, call)
}
