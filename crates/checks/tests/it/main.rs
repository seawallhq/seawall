//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../common/mod.rs"]
mod common;

#[path = "../advisory_checks_tests.rs"]
mod advisory_checks_tests;
#[path = "../comparison_tests.rs"]
mod comparison_tests;
#[path = "../draft_tests.rs"]
mod draft_tests;
#[path = "../explanation_tests.rs"]
mod explanation_tests;
#[path = "../facts_accounts.rs"]
mod facts_accounts;
#[path = "../facts_audit.rs"]
mod facts_audit;
#[path = "../facts_boot.rs"]
mod facts_boot;
#[path = "../facts_cron.rs"]
mod facts_cron;
#[path = "../facts_files.rs"]
mod facts_files;
#[path = "../facts_firewall.rs"]
mod facts_firewall;
#[path = "../facts_kernel.rs"]
mod facts_kernel;
#[path = "../facts_logging.rs"]
mod facts_logging;
#[path = "../facts_mounts.rs"]
mod facts_mounts;
#[path = "../facts_pam.rs"]
mod facts_pam;
#[path = "../facts_release_support.rs"]
mod facts_release_support;
#[path = "../facts_services.rs"]
mod facts_services;
#[path = "../facts_sshd.rs"]
mod facts_sshd;
#[path = "../facts_sudo.rs"]
mod facts_sudo;
#[path = "../facts_time.rs"]
mod facts_time;
#[path = "../format_tests.rs"]
mod format_tests;
#[path = "../generated_tests.rs"]
mod generated_tests;
#[path = "../library_tests.rs"]
mod library_tests;
#[path = "../mapping_tests.rs"]
mod mapping_tests;
#[path = "../nuclei_templates.rs"]
mod nuclei_templates;
#[path = "../osv_tests.rs"]
mod osv_tests;
#[path = "../outside_format_tests.rs"]
mod outside_format_tests;
#[path = "../outside_library_tests.rs"]
mod outside_library_tests;
#[path = "../plant_tests.rs"]
mod plant_tests;
#[path = "../profile_tests.rs"]
mod profile_tests;
