//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../common/mod.rs"]
mod common;

#[path = "../binary.rs"]
mod binary;
#[path = "../dependencies.rs"]
mod dependencies;
#[path = "../linux_only.rs"]
mod linux_only;
#[path = "../refused_input.rs"]
mod refused_input;
#[path = "../runner_only.rs"]
mod runner_only;
#[path = "../units.rs"]
mod units;
