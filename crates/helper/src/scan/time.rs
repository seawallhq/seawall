//! The time of a scan and the programs that it runs within it.

use std::time::Duration;

use protocol::tables::Program;

use super::Programs;
use crate::run::{Output, Within};

/// The time since the start of the scan, and its end.
pub(super) struct Time<'a> {
    pub(super) clock: &'a dyn Fn() -> Duration,
    pub(super) end: Duration,
}

impl Time<'_> {
    /// Whether the scan must end.
    pub(super) fn is_over(&self) -> bool {
        self.left().is_zero()
    }

    pub(super) fn left(&self) -> Duration {
        self.end.saturating_sub((self.clock)())
    }
}

/// A program that the scan can run more than once.
pub(super) struct Repeated<'a> {
    pub(super) programs: Programs<'a>,
    pub(super) program: Program,
    /// The most time of one run.
    pub(super) most: Duration,
    /// A run did not end after it was killed, so no other one starts.
    held: bool,
}

impl<'a> Repeated<'a> {
    pub(super) fn new(programs: Programs<'a>, program: Program, most: Duration) -> Self {
        Self {
            programs,
            program,
            most,
            held: false,
        }
    }

    /// The output of a run that ended within its time and within the time of the scan, whatever its exit
    /// code. `None` for any other end.
    pub(super) fn output(&mut self, args: &[&str], time: &Time) -> Option<Output> {
        let most = self.most.min(time.left());
        if self.held || most.is_zero() {
            return None;
        }
        match (self.programs)(self.program, args, most) {
            Ok(Within::Ended(output)) => Some(output),
            Ok(Within::Left) => {
                self.held = true;
                None
            }
            Ok(Within::Stopped) | Err(_) => None,
        }
    }
}
