//! The data of Seawall's page: the record as a checked source that a program can follow.
//!
//! [`Source`] reads the record itself, checks every line and follows the file while the gateway
//! writes. [`Fold`] turns the lines into the states of servers, their lanes, the runs and the plans.
//! A caller gets the fold of a source only through [`Source::view`], and gets no view while the
//! record is broken, lost or not read. So a state never stands beside a record that does not carry
//! it.
//!
//! The library only reads. It opens no socket and starts no process. No program uses it yet.
//!
//! See docs/designs/seawall.md, "11. `crates/web/`".

#![forbid(unsafe_code)]

mod fold;
mod plans;
mod source;

pub use fold::{Answer, At, Fold, Lanes, Phase, Run, Server, Span, Try, Word};
pub use plans::{Plan, PlanLine, PlanState};
pub use source::{POLL, Source, Trouble, View};
