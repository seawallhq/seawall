//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../support/mod.rs"]
mod support;

#[path = "../by_hand.rs"]
mod by_hand;
#[path = "../fold_tests.rs"]
mod fold_tests;
#[path = "../source_tests.rs"]
mod source_tests;
