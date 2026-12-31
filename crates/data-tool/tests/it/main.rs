//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../../../cli/tests/support/skip.rs"]
mod skip;

#[path = "../nuclei_templates_tests.rs"]
mod nuclei_templates_tests;
#[path = "../providers_tests.rs"]
mod providers_tests;
