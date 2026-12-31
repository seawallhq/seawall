//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../common/mod.rs"]
mod common;

#[path = "../lookup_tests.rs"]
mod lookup_tests;
#[path = "../service_tests.rs"]
mod service_tests;
#[path = "../source_tests.rs"]
mod source_tests;
#[path = "../test_hooks_off.rs"]
mod test_hooks_off;
