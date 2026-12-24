//! Seawall's page: the server that shows it to one person, and the record as a checked source that a
//! program can follow.
//!
//! [`PageServer`] serves a [`Page`] on 127.0.0.1 to the person who started `seawall web`, and to nobody
//! else. It shows the user and the role, and no data of a server yet.
//!
//! [`Source`] reads the record itself, checks every line and follows the file while the gateway
//! writes. [`Fold`] turns the lines into the states of servers, their lanes, the runs and the plans.
//! A caller gets the fold of a source only through [`Source::view`], and gets no view while the
//! record is broken, lost or not read. So a state never stands beside a record that does not carry
//! it.
//!
//! The library writes nothing and starts no process. Its only socket is the one of [`PageServer`]. No
//! program uses [`Source`] yet.
//!
//! See docs/designs/seawall.md, "11. `crates/web/`".

#![forbid(unsafe_code)]

mod caller;
mod fold;
mod page;
// The build script uses this file. The library has it for the tests.
#[cfg(test)]
mod page_list;
mod plans;
mod request;
mod server;
#[cfg(test)]
mod server_tests;
mod session;
mod source;

pub use fold::{Answer, At, Fold, Lanes, Phase, Run, Server, Span, Try, Word};
pub use page::Page;
pub use plans::{Plan, PlanLine, PlanState};
pub use server::{PageServer, StartError};
pub use source::{POLL, Source, Trouble, View};
