//! Seawall's page: the server that shows it to one person, and the record as a checked source that a
//! program can follow.
//!
//! [`PageServer`] serves a [`Page`] on 127.0.0.1 to the person who started `seawall web`, and to nobody
//! else. The page shows the servers of the scope file, each with its word and its lane.
//!
//! [`Source`] reads the record itself, checks every line and follows the file while the gateway
//! writes. [`Fold`] turns the lines into the states of servers, their lanes, the runs and the plans.
//! A caller gets the fold of a source only through [`Source::view`], and gets no view while the
//! record is broken, lost or not read. So a state never stands beside a record that does not carry
//! it.
//!
//! The library writes no file and starts no process. It has the socket of [`PageServer`], and it
//! connects to the gateway: to see that it answers, to ask `status` of a run that is open in the record,
//! and to ask `plan_show` of a plan that waits, that started, or that is kept and open in a page. It sends
//! no other request.
//!
//! See docs/designs/seawall.md, "11. `crates/web/`".

#![forbid(unsafe_code)]

// The lines of a record that the tests of both kinds use name this crate from outside.
#[cfg(test)]
extern crate self as web;

mod advice;
mod caller;
mod detail;
#[cfg(test)]
mod detail_tests;
mod fixes;
#[cfg(test)]
mod fixes_tests;
mod fold;
mod follow;
mod gateway;
mod lane;
mod list;
#[cfg(test)]
mod list_tests;
mod page;
// The build script uses this file. The library has it for the tests.
#[cfg(test)]
mod page_list;
mod plans;
mod record;
mod request;
mod sentence;
mod server;
#[cfg(test)]
mod server_tests;
mod session;
mod source;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;
mod text;

pub use fold::{Answer, At, Fold, Lanes, Moment, Phase, Run, Server, Span, Try, Word};
pub use follow::Paths;
pub use page::Page;
pub use plans::{Plan, PlanLine, PlanState};
pub use server::{PageServer, StartError};
pub use source::{Before, Extent, POLL, Source, Trouble, View};
