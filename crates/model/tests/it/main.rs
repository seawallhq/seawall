//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../chat_tests.rs"]
mod chat_tests;
#[path = "../config_tests.rs"]
mod config_tests;
#[path = "../filter_tests.rs"]
mod filter_tests;
#[path = "../pseudonym_tests.rs"]
mod pseudonym_tests;
#[path = "../statement_tests.rs"]
mod statement_tests;
#[path = "../wire_tests.rs"]
mod wire_tests;
