//! What the helper and the tool must agree on: the closed lists of facts, step types and health
//! types, the forms of their arguments, the tables of the step types, of accounts and of
//! `listening` values, the exit codes, Debian and RPM version order and the form of `helper/SHA256SUMS`. [`parse`] holds the parsers that
//! turn the raw outputs behind the helper's facts into their values, and the parser of the
//! approvers file. [`plan_block`] writes and parses the plan block that an approver signs, and
//! [`sshsig`] checks the approver's `SSHSIG` signature over it or over a domain state.
//! [`copy_block`] does both for the plan of a copy of a server. [`SIGNED_PLANS_REQUIRED`] says
//! that the helper's `apply` refuses a plan that comes with no signature. [`recipe`] describes each
//! fix as a list of actions, which the helper carries out, and [`by_hand`] writes the same actions as
//! commands for a person. [`release`] gives the family of a distribution and the release that the
//! rules use, and [`names`] the names that differ between the families. [`kind`] holds the kinds of fix,
//! which a `confirm` and a `reverse` name. [`batch`] holds the input
//! rules and the output framing of the helper's `inspect batch`. [`frames`] holds the frames between
//! the front part that an SSH key starts and the services behind the sockets. [`setup_file`] is the file
//! that the tool writes for the setup program of a server.
//!
//! The values are the helper's, from "Closed lists" and "The helper" of docs/designs/seawall.md.
//! docs/designs/check_library.md, "The Rust helper", says why one crate holds them: the tool and
//! the helper then have one copy of each.

#![forbid(unsafe_code)]

use std::ops::RangeInclusive;

pub mod args;
pub mod batch;
pub mod by_hand;
pub mod copy_block;
pub mod debver;
pub mod facts;
pub mod frames;
pub mod kind;
pub mod names;
pub mod parse;
pub mod plan_block;
pub mod recipe;
pub mod release;
pub mod rpmver;
pub mod setup_file;
pub mod sshsig;
pub mod steps;
pub mod sums;
pub mod tables;

/// Exit 0: the mode succeeded. For `inspect`, the fact is on stdout.
pub const EXIT_OK: i32 = 0;

/// Exit 1: for `inspect`, the helper cannot read the fact. For `apply`, `confirm` and
/// `reverse`, the mode failed and the target is as before. One line on stderr gives the reason.
pub const EXIT_CANNOT: i32 = 1;

/// The start of the reason when the helper read a file and cannot tell what a line of it does. After
/// it comes the place, `<file> line <number>`.
pub const CANNOT_TELL: &str = "cannot tell: ";

/// The most bytes of the place after [`CANNOT_TELL`].
pub const MAX_PLACE: usize = 512;

/// The place in a reason that starts with [`CANNOT_TELL`]. `None` for another reason, and for a place
/// that a terminal cannot show as it is: only printable ASCII counts, at most [`MAX_PLACE`] of it.
pub fn cannot_tell_place(reason: &str) -> Option<&str> {
    reason.strip_prefix(CANNOT_TELL).filter(|place| {
        (1..=MAX_PLACE).contains(&place.len()) && place.bytes().all(|c| matches!(c, b' '..=b'~'))
    })
}

/// Exit 2: for `apply`, `confirm` and `reverse`, the mode failed and the target can be changed.
/// The saved state stays for a later `reverse`. One line on stderr gives the reason.
pub const EXIT_CHANGED: i32 = 2;

/// Exit 3: for `apply` only, another run of the helper holds the plan id. The plan id has a
/// saved state or a loaded reverse timer, or the wait for the lock ended and another run had
/// claimed the nonce of the plan's signed block. This run changed nothing, but the other run can
/// change the target. One line on stderr gives the reason.
pub const EXIT_IN_USE: i32 = 3;

/// Exit 4: for `ask` only, the answer of the service was cut or malformed after the request went out.
/// Nothing says how the run ended, so it is never a success and never "nothing changed". One line on
/// stderr names the socket.
pub const EXIT_UNKNOWN: i32 = 4;

/// Exit 64: the helper refused the input, and no command ran. One line on stderr gives the reason.
pub const EXIT_REFUSED: i32 = 64;

/// The most characters of a plan id. [`args::valid_plan_id`] gives the whole form.
pub const PLAN_ID_MAX_LEN: usize = 64;

/// Whether the helper's `apply` needs a signed plan block on its standard input.
///
/// `true`: an `apply` with empty standard input is refused with `signature_missing`, and a plan
/// block that comes is checked in full ("Approver-signed plans" of docs/designs/check_library.md).
/// The gateway, the executor and the command line sign and send every plan.
pub const SIGNED_PLANS_REQUIRED: bool = true;

/// The guard delay in seconds. [`args::valid_guard_delay`] gives the form of the word.
pub const GUARD_DELAY_SECONDS: RangeInclusive<u64> = 30..=3600;
