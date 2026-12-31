//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../support/mod.rs"]
mod support;

#[path = "../openpgp_tests.rs"]
mod openpgp_tests;
#[path = "../reader_tests.rs"]
mod reader_tests;
#[path = "../search_tests.rs"]
mod search_tests;
