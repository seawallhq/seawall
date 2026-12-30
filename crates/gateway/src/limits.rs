//! The limits that the gateway and the command line share: the bounds of the answers to `status`, `fix_plan`, `fix_approve` and `fix_settle`, which the
//! command line uses for its read timeouts and its longest response line, and the limit of a request to
//! the executor. They live here because the command line depends on this crate and not on `checks`. The
//! tests of the executor and of the command line hold their own times to the limit of the executor.
//!
//! None of the bounds of the answers follows from the number of the checks: the tests of
//! `check_flow.rs` hold a library of 400 checks to them, and the built-in library.
//!
//! `status` gives the results of a target in pages of whole lines, so its longest answer follows
//! from the largest single check.
//!
//! The size rule: a line holds the value of each read of its check at most once, and one result takes
//! at most [`result_factor`] times the `max_output` of its fact. That factor covers the escaped
//! value and the `items` of the finding. A value of the wrong form gives no items, and each of its
//! bytes takes at most 6 bytes in JSON. The text of a failed read is cut to
//! `gateway::read::MAX_DETAIL`. So 8 reads of facts of 256 KiB stay below [`MAX_LINE_BYTES`] for
//! any helper, also a hostile one. The gateway writes only the start of a value over 16 KiB, so its own
//! lines are smaller. The bounds count whole values, because the record can hold lines of an earlier
//! version, which have them. A read with `module_line` adds the read of its PAM stack, and the
//! loader takes at most 12 reads. The largest such line has 4 reads of 64 KiB and 8 of 256 KiB, at
//! most 18 MiB. A fact of 4 MiB could pass it when every byte of its value is escaped, and the command
//! line would then refuse the response and end. The finding of a `scan` cannot: its line holds 16 KiB of
//! the value, and its items hold each printed line of one class once. JSON needs at most two bytes for
//! a byte of such a line, so the items take 8 MiB and the names of their keys. A check that requires
//! another one runs only when that one is `clean`, so one answer has the items of one `scan`.
//!
//! The left-out folders of a `scan` change none of these bounds. The parser of the fact takes at most 64
//! mounts in 8 KiB, so they add at most 16 KiB in JSON to a line. An answer to `report` names at most 3
//! folders of at most 201 bytes for each clean check, about 1.3 KiB, so no helper can push it over the
//! limit of the command line.
//!
//! [`EXECUTOR_SECONDS`] and [`SETTLE_SECONDS`] are no bounds of an answer. They are the limits of one
//! request to the executor and of the steps after a failed apply.
//!
//! [`valid_reason`] is the form of the reason of a `fix_decline`. The command line asks again with the
//! same rule that the gateway refuses with.

use protocol::facts::Fact;

use crate::read::{BATCH_CLOSE_GRACE, SCAN_CALL_TIMEOUT};
use crate::ssh::CLOSE_TIMEOUT;

/// The seconds that one helper call takes at most, except a `scan`.
pub const CALL_SECONDS: u64 = 30;

/// The seconds that one request to the executor takes at most, from the connect to the last byte of
/// the answer: an `apply`, `confirm`, `reverse` or `cancel`.
///
/// The executor itself needs at most 122 seconds after it has the request: 30 for the gate with its
/// connects, 90 for the mode command, and 1 each for the close of the channel and of the session.
/// The rest is margin for a busy machine. A call that ends at this limit leaves its plan
/// `unknown`, so a limit below the executor's own time would do that to a fix that still works.
///
/// The executor counts a connection until its work ends, also when the gateway has gone. A `cancel`
/// that the gateway gave up earlier would still hold one, next to the one of a new request.
pub const EXECUTOR_SECONDS: u64 = 180;

/// The seconds that the steps for one target take at most, after a failed apply, in a `fix_settle` and
/// at a start: the gate, a `cancel`, and the reads of `nonce` and `pending`.
pub const SETTLE_SECONDS: u64 = 3 * CALL_SECONDS + EXECUTOR_SECONDS;

/// The seconds that one `fix_settle` takes at most: 60 to read the record, which nothing in the gateway
/// bounds, and the steps for its target.
pub const FIX_SETTLE_SECONDS: u64 = 60 + SETTLE_SECONDS;

/// The most helper calls of one `fix_plan`: the gate, `os_release` and the reads of one check and
/// of all its requirements, which the library loader bounds.
pub const FIX_PLAN_CALLS: u64 = 2 + checks::MAX_TOTAL_READS as u64;

/// The seconds that the helper calls of one `fix_plan` take at most: one of them can be the `scan`,
/// which has a longer limit than the others.
pub const FIX_PLAN_SECONDS: u64 = (FIX_PLAN_CALLS - 1) * CALL_SECONDS + SCAN_CALL_TIMEOUT.as_secs();

/// The seconds of the health check `ssh_reconnect`.
pub const SSH_RECONNECT_SECONDS: u64 = 20;

/// The seconds of the health check `tcp_connect`.
pub const TCP_CONNECT_SECONDS: u64 = 10;

/// The seconds between `ssh_reconnect` and the batch of the health checks after a step, so that a
/// service that dies soon after the step is seen.
pub const HEALTH_WAIT_SECONDS: u64 = 10;

/// The seconds that one batch of the health checks takes at most, its closing included.
pub const HEALTH_READ_SECONDS: u64 = 30;

/// The deadline of such a batch, in seconds from its start. The rest of [`HEALTH_READ_SECONDS`] is
/// for its closing.
pub const HEALTH_READ_DEADLINE_SECONDS: u64 = 27;
const _: () = assert!(
    HEALTH_READ_DEADLINE_SECONDS + BATCH_CLOSE_GRACE.as_secs() + CLOSE_TIMEOUT.as_secs()
        <= HEALTH_READ_SECONDS
);

/// The most ports of a target that `ports_unchanged` connects to.
pub const MAX_PORT_CONNECTS: usize = 64;

/// The most of these connections that are open at once.
pub const PORT_CONNECTS_AT_ONCE: usize = 8;

/// The seconds that one of these connections takes at most.
pub const PORT_CONNECT_SECONDS: u64 = 10;

/// The seconds that the connections to all ports take at most.
pub const PORTS_SECONDS: u64 =
    (MAX_PORT_CONNECTS.div_ceil(PORT_CONNECTS_AT_ONCE) as u64) * PORT_CONNECT_SECONDS;

/// The seconds that the target calls of one `fix_approve` take at most: the state before the step,
/// the apply, `ssh_reconnect`, the state after the step, then the confirm or the reverse.
/// `tcp_connect` is not in the sum, because no step type has it together with a check that compares
/// the two states. After a failed apply, the steps of [`SETTLE_SECONDS`] take the place of all that
/// comes after the apply, and need less time.
pub const FIX_APPROVE_SECONDS: u64 = HEALTH_READ_SECONDS
    + PORTS_SECONDS
    + EXECUTOR_SECONDS
    + SSH_RECONNECT_SECONDS
    + HEALTH_WAIT_SECONDS
    + HEALTH_READ_SECONDS
    + PORTS_SECONDS
    + EXECUTOR_SECONDS;
const _: () = assert!(
    HEALTH_READ_SECONDS + PORTS_SECONDS + EXECUTOR_SECONDS + SETTLE_SECONDS <= FIX_APPROVE_SECONDS
);

/// The most bytes of one result in an answer, as a multiple of the `max_output` of its fact.
///
/// Field 1 of a line stands in the answer three times when the line is an item: in the value, in
/// the key of the item and in its fields. JSON writes a double quote as two bytes. So a name of
/// double quotes that fills the value of `accounts` or `root_path` takes 6 times its size. The same
/// holds for a service name of backslashes in `active_units`, and a file name of double quotes in
/// `glob_meta` or `sshd_host_keys` comes close to it. A line of `groups` can be 6 bytes long, and the names and marks of
/// its item in JSON make that 8 times.
pub fn result_factor(fact: Fact) -> u64 {
    match fact {
        Fact::Groups => 8,
        Fact::Accounts
        | Fact::ActiveUnits
        | Fact::GlobMeta
        | Fact::RootPath
        | Fact::SshdHostKeys => 6,
        _ => 4,
    }
}

/// The size of a page of `status` with results: the entries of its lines and the commas between
/// them. An entry that is larger is a page of its own.
pub const PAGE_BYTES: u64 = 4 * 1024 * 1024;

/// The most bytes of the entry of one check line: one read of 4 MiB, the largest fact limit of the
/// design, times its [`result_factor`] of 4, and 4 MiB of room.
pub const MAX_LINE_BYTES: u64 = 20 * 1024 * 1024;

/// The longest answer to `status` with results and to `fix_plan`. The longest one is that of a
/// `fix_plan` whose reads, the most that the library loader accepts, are all of 256 KiB with the
/// largest [`result_factor`]: 24 MiB. It is larger than a page and than a line. 1 MiB is for the
/// targets, the counts and the keys around the lines.
pub const MAX_RESPONSE: u64 = checks::MAX_TOTAL_READS as u64 * 8 * 256 * 1024 + 1024 * 1024;

/// The most characters of the reason of a `fix_decline`.
pub const MAX_REASON: usize = 600;

/// Whether the text can be the reason of a `fix_decline`: at most [`MAX_REASON`] characters on one line,
/// with no control character, and with no character that is invisible or turns the direction of the
/// text. The screen of a later plan shows the reason to an approver, so it must not hide a word or
/// draw over another row. Every reason that passes here can be shown.
pub fn valid_reason(text: &str) -> bool {
    text.chars().count() <= MAX_REASON && !text.chars().any(hides)
}

/// A control character, a line separator, a blank other than the ordinary space, or a character that has
/// no glyph of its own: the format characters of Unicode and the fillers. The variation selectors of
/// emoji pass. The screen breaks a line only at an ordinary space, so a row of other blanks could move
/// a word to the start of the next line, where it looks like a row of its own.
fn hides(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::steps::{HealthType, StepType};

    /// The seconds of the target calls of a `fix_approve` of this step type.
    fn seconds(step: StepType) -> u64 {
        let has = |health| step.health().contains(&health);
        let when = |held: bool, seconds: u64| if held { seconds } else { 0 };
        let ports = has(HealthType::PortsUnchanged);
        let batch = ports || has(HealthType::UnitsUnchanged) || has(HealthType::FactValue);
        let state = when(batch, HEALTH_READ_SECONDS) + when(ports, PORTS_SECONDS);
        state
            + EXECUTOR_SECONDS
            + when(has(HealthType::SshReconnect), SSH_RECONNECT_SECONDS)
            + when(has(HealthType::TcpConnect), TCP_CONNECT_SECONDS)
            + when(batch, HEALTH_WAIT_SECONDS)
            + state
            + EXECUTOR_SECONDS
    }

    #[test]
    fn a_fix_approve_of_each_step_type_fits_its_limit() {
        for step in StepType::ALL {
            assert!(seconds(step) <= FIX_APPROVE_SECONDS, "{step:?}");
        }
        assert_eq!(seconds(StepType::SysctlSet), FIX_APPROVE_SECONDS);
        assert_eq!(seconds(StepType::FirewallRestrictPort), 390);
        assert_eq!((PORTS_SECONDS, FIX_APPROVE_SECONDS), (80, 610));
    }
}
