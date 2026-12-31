//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../support/backlog.rs"]
mod backlog;
#[path = "../support/closed_port.rs"]
mod closed_port;
#[path = "../support/domain_gateway.rs"]
mod domain_gateway;
#[path = "../support/fake_lookup.rs"]
mod fake_lookup;
#[path = "../support/ssh_server.rs"]
mod ssh_server;

#[path = "../domain_tests.rs"]
mod domain_tests;
#[path = "../gateway_tests.rs"]
mod gateway_tests;
#[path = "../lapse_tests.rs"]
mod lapse_tests;
#[path = "../lookup_client_tests.rs"]
mod lookup_client_tests;
#[path = "../scope_domain_tests.rs"]
mod scope_domain_tests;
#[path = "../ssh_tests.rs"]
mod ssh_tests;
#[path = "../test_hooks_off.rs"]
mod test_hooks_off;
