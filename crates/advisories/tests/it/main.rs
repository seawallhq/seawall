//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../aliases_tests.rs"]
mod aliases_tests;
#[path = "../config_tests.rs"]
mod config_tests;
#[path = "../form_tests.rs"]
mod form_tests;
#[path = "../generated_tests.rs"]
mod generated_tests;
#[path = "../index_tests.rs"]
mod index_tests;
#[path = "../parse_tests.rs"]
mod parse_tests;
#[path = "../releases_tests.rs"]
mod releases_tests;
#[path = "../rpm_tests.rs"]
mod rpm_tests;
