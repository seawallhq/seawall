//! Passes the time limits of a call without waiting for them. The call runs beside the steps of the
//! test, which wait until the test server has something and then move the clock of tokio.
//!
//! Each file that includes this one uses only part of it, so dead code is allowed here.

#![allow(dead_code)]

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

/// How long a step waits, in real time, which [`pass`] does not move.
const PATIENCE: Duration = Duration::from_secs(60);

/// Runs the call beside the steps, and gives its result. The steps stop when the call ends first,
/// so the assertions of the test judge a call that ended too early. After the last step, the call
/// must end within [`PATIENCE`].
pub async fn beside<T>(call: impl Future<Output = T>, steps: impl Future<Output = ()>) -> T {
    let mut call = pin!(call);
    tokio::select! {
        biased;
        result = &mut call => return result,
        () = steps => {}
    }
    tokio::select! {
        biased;
        result = call => result,
        () = wait_until("the call did not end", || false) => unreachable!("the wait panics"),
    }
}

/// Waits until it is done. After [`PATIENCE`], it panics with the message, which names what did not
/// come. The clock of tokio must run: while it is paused, a wait for a socket jumps to the next
/// timer.
pub async fn wait_until(missing: &str, done: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "{missing}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Moves the clock of tokio by this time. It needs a current-thread runtime.
///
/// It never gives the control back between the pause and the resume. So the clock runs again, also
/// when the call ends at this moment and [`beside`] drops the steps.
pub async fn pass(time: Duration) {
    let mut moved = pin!(tokio::time::advance(time));
    poll_fn(|context| {
        tokio::time::pause();
        // The first poll moves the clock. A second one would only let other tasks run.
        let _ = moved.as_mut().poll(context);
        tokio::time::resume();
        Poll::Ready(())
    })
    .await;
}

/// How long an attempt to connect may take: `CONNECT_TIMEOUT` of the client under test.
const ATTEMPT: Duration = Duration::from_secs(10);

/// Passes the limit of a call that connects again and again to a server that resets each
/// connection. `attempts` gives the number of connections that the server counted.
///
/// The clock moves in steps of one second, each after a new connection. The server counts a
/// connection before it resets it, so an attempt can be open during a step. It ended before the
/// second step after it, so it loses at most two seconds of [`ATTEMPT`]. One step over the whole
/// limit would end an open attempt at its own limit. The call must end within the limit and
/// [`ATTEMPT`].
pub async fn pass_with_attempts(limit: Duration, attempts: impl Fn() -> usize) {
    wait_until("the second connection did not come", || attempts() >= 2).await;
    for _ in 0..(limit + ATTEMPT).as_secs() {
        pass(Duration::from_secs(1)).await;
        let before = attempts();
        wait_until("no new connection came", || attempts() > before).await;
    }
    panic!("the call still runs after its limit");
}
