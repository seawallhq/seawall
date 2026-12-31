//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../range_files_tests.rs"]
mod range_files_tests;
#[path = "../stub_ct_tests.rs"]
mod stub_ct_tests;
