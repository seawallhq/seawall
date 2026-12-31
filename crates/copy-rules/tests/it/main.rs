//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../common/mod.rs"]
mod common;

#[path = "../debian_tests.rs"]
mod debian_tests;
#[path = "../generated_tests.rs"]
mod generated_tests;
#[path = "../rules_tests.rs"]
mod rules_tests;
#[path = "../tree_tests.rs"]
mod tree_tests;
