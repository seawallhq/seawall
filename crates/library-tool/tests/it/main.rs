//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../advisories_fixture_tests.rs"]
mod advisories_fixture_tests;
#[path = "../import_stig_tests.rs"]
mod import_stig_tests;
#[path = "../plants_tests.rs"]
mod plants_tests;
