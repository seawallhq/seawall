//! The new tries of a listing of `nft`, for the reads of [`crate::inspect`] and for the listings of
//! [`crate::runner`]. Another program can change the rules while `nft` lists them. `nft` 1.0.2 then
//! sometimes exits 1 with no text, and `nft` 1.1.3 sometimes exits 0 with a listing that has a table
//! twice and lacks rules.
//!
//! The undo of a firewall step uses the same tries for the delete of its table, with the listing that
//! says whether the table is gone.
//!
//! This file starts no program. The caller does that, and says which result needs a new try.

use std::cell::Cell;
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use protocol::GUARD_DELAY_SECONDS;

use crate::write::{LOAD_LOCK_WAIT, LOCK_WAIT, RULESET_LOCK_WAIT};

/// How often one listing or delete runs before it gives up, and the pause between two runs.
pub(crate) const TRIES: u32 = 10;
pub(crate) const PAUSE: Duration = Duration::from_millis(200);
/// How long the new tries of one call of the helper may take, a batch included. The gateway waits 30
/// seconds for a fact and 120 seconds for a batch, and a listing of many rules can take seconds. In
/// the check service, the time also covers the calls of the firewall reader.
pub(crate) const RETRY_TIME: Duration = Duration::from_secs(5);
/// The part of [`RETRY_TIME`] that `apply` keeps for its restore: the delete of the table and the
/// listings. What the reads and listings before the restore leave of the other part goes to the restore
/// too.
pub(crate) const RESTORE_TIME: Duration = Duration::from_secs(2);
/// The most bytes of a program's error text in a reason.
const MAX_ERROR_LINE: usize = 200;

// The new tries of a fix hold the locks of the helper, and the timer of the fix runs beside them. So
// their time is below each wait for a lock and below the shortest guard delay. It limits when a new
// try starts. The last run of `nft` can go on after it, because no program has a time limit. The
// first try and the other work under the lock are not in this time either, so a run can still hold a
// lock longer than another run waits.
const _: () = {
    let time = RETRY_TIME.as_secs();
    assert!(time < RULESET_LOCK_WAIT.as_secs());
    assert!(time < LOCK_WAIT.as_secs());
    assert!(time < LOAD_LOCK_WAIT.as_secs());
    assert!(time < *GUARD_DELAY_SECONDS.start());
    assert!(RESTORE_TIME.as_secs() < time);
};

/// Runs `list` until it gives a `Break`, which is the answer. A `Continue` is a failed try with what
/// the caller knows of it. After the last try, the error is that of the last one, with the
/// number of tries.
///
/// There are at most [`TRIES`] tries. A new one starts only when one as long as the last fits into
/// the time that is `left`, so the other listings of the same call keep their time.
pub(crate) fn until_answer<T, E>(
    left: &Cell<Duration>,
    now: impl Fn() -> Instant,
    pause: impl Fn(Duration),
    mut list: impl FnMut() -> ControlFlow<T, E>,
) -> Result<T, (E, u32)> {
    let mut tries = 1;
    let mut start = now();
    loop {
        let listed = list();
        let took = now().duration_since(start);
        // The first try is free, and any other has its pause in its time.
        let next = if tries == 1 {
            took + PAUSE
        } else {
            left.set(left.get().saturating_sub(took));
            took
        };
        let why = match listed {
            ControlFlow::Break(answer) => return Ok(answer),
            ControlFlow::Continue(why) => why,
        };
        if tries == TRIES || next > left.get() {
            return Err((why, tries));
        }
        start = now();
        pause(PAUSE);
        tries += 1;
    }
}

/// Whether a failed program said why: it exited with a code other than 0, and its standard error has
/// a character to show. Without a reason, a change of the rules is a possible cause.
pub(crate) fn gave_a_reason(code: Option<i32>, stderr: &[u8]) -> bool {
    code.is_some_and(|code| code != 0)
        && String::from_utf8_lossy(stderr).contains(|c: char| !c.is_control() && !c.is_whitespace())
}

/// The first line of a program's error text that is not blank, at most [`MAX_ERROR_LINE`] bytes of
/// it. Each control character is a space, so the reason stays one line of printable text.
pub(crate) fn error_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .map(|line| line.replace(char::is_control, " "))
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default();
    let line = line.trim();
    line[..line.floor_char_boundary(MAX_ERROR_LINE)]
        .trim_end()
        .to_string()
}

/// The same as [`lists_a_table_twice`] for the output of `nft -j`. It has a `\` before a quote in a name or
/// a text, so only the object of a table starts like this.
pub(crate) fn json_lists_a_table_twice(json: &str) -> bool {
    let mut seen = HashSet::new();
    json.split("{\"table\": {")
        .skip(1)
        .filter_map(|table| table.split(", \"handle\": ").next())
        .any(|table| !seen.insert(table))
}

/// Whether a listing has two lines `table <family> <name>` of one family and name, which no ruleset
/// has.
pub(crate) fn lists_a_table_twice(listing: &str) -> bool {
    let mut seen = HashSet::new();
    listing
        .lines()
        .filter(|line| line.starts_with("table "))
        .map(|line| line.split_ascii_whitespace().take(3).collect::<Vec<_>>())
        .any(|table| !seen.insert(table))
}
