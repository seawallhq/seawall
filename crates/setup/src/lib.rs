//! `seawall-setup`: the setup program for the checks of a server. A person runs it on the server, as
//! root and at a terminal. It shows each part with its rights, asks for each one, and installs only the
//! parts that the person accepts.
//!
//! [`parts`] holds the one table of the parts and the steps of each. [`install`] carries the steps out,
//! and [`by_hand`] prints the same steps as commands, so the two leave the same server. [`look`] says
//! what is there before the first change and refuses what it does not know. [`screen`] asks the
//! questions. [`system`] is the server as these modules see it, so that the tests use a folder.

#![forbid(unsafe_code)]

use std::fmt;

pub mod by_hand;
pub mod install;
pub mod look;
pub mod parts;
pub mod screen;
pub mod system;

/// Why the program ends without the result that the person asked for: one word for a search, and what to
/// do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// The reason in one word, such as `terminal_required`.
    pub reason: &'static str,
    /// What was found and what to do.
    pub text: String,
}

impl Stop {
    /// A stop with its reason and its text.
    pub fn new(reason: &'static str, text: impl Into<String>) -> Self {
        Self {
            reason,
            text: text.into(),
        }
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.text)
    }
}

impl std::error::Error for Stop {}
