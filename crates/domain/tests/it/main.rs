//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../allowlist_tests.rs"]
mod allowlist_tests;
#[path = "../classify_tests.rs"]
mod classify_tests;
#[path = "../ct_tests.rs"]
mod ct_tests;
#[path = "../decision_tests.rs"]
mod decision_tests;
#[path = "../dns_tests.rs"]
mod dns_tests;
#[path = "../generated_tests.rs"]
mod generated_tests;
#[path = "../hosts_tests.rs"]
mod hosts_tests;
#[path = "../mail_tests.rs"]
mod mail_tests;
#[path = "../net_tests.rs"]
mod net_tests;
#[path = "../proof_tests.rs"]
mod proof_tests;
#[path = "../rdap_tests.rs"]
mod rdap_tests;
#[path = "../state_tests.rs"]
mod state_tests;
