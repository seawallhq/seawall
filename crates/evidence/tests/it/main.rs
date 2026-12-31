//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../audit_tests.rs"]
mod audit_tests;
#[path = "../chain_tests.rs"]
mod chain_tests;
#[path = "../follow_tests.rs"]
mod follow_tests;
