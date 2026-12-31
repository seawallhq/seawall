//! The one test program of this crate. Each file of `tests/` is a module of it, so that cargo links
//! one program and not one for each file. A test of `xtask` fails when a file has no line here.

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/signing.rs"]
mod signing;

#[path = "../args_tests.rs"]
mod args_tests;
#[path = "../batch_tests.rs"]
mod batch_tests;
#[path = "../config_tests.rs"]
mod config_tests;
#[path = "../copy_block_tests.rs"]
mod copy_block_tests;
#[path = "../debver_tests.rs"]
mod debver_tests;
#[path = "../facts_accounts.rs"]
mod facts_accounts;
#[path = "../facts_apparmor.rs"]
mod facts_apparmor;
#[path = "../facts_approver_keys.rs"]
mod facts_approver_keys;
#[path = "../facts_apt_setting.rs"]
mod facts_apt_setting;
#[path = "../facts_apt_sources.rs"]
mod facts_apt_sources;
#[path = "../facts_audit.rs"]
mod facts_audit;
#[path = "../facts_banner.rs"]
mod facts_banner;
#[path = "../facts_config_value.rs"]
mod facts_config_value;
#[path = "../facts_file_meta.rs"]
mod facts_file_meta;
#[path = "../facts_firewall.rs"]
mod facts_firewall;
#[path = "../facts_grub_password.rs"]
mod facts_grub_password;
#[path = "../facts_helper_checksum.rs"]
mod facts_helper_checksum;
#[path = "../facts_kernel_cmdline.rs"]
mod facts_kernel_cmdline;
#[path = "../facts_kernel_release.rs"]
mod facts_kernel_release;
#[path = "../facts_kmod.rs"]
mod facts_kmod;
#[path = "../facts_limits.rs"]
mod facts_limits;
#[path = "../facts_listening.rs"]
mod facts_listening;
#[path = "../facts_listening_ports.rs"]
mod facts_listening_ports;
#[path = "../facts_login_files.rs"]
mod facts_login_files;
#[path = "../facts_mount.rs"]
mod facts_mount;
#[path = "../facts_nonce.rs"]
mod facts_nonce;
#[path = "../facts_os_release.rs"]
mod facts_os_release;
#[path = "../facts_packages.rs"]
mod facts_packages;
#[path = "../facts_pam_stack.rs"]
mod facts_pam_stack;
#[path = "../facts_parts.rs"]
mod facts_parts;
#[path = "../facts_pending.rs"]
mod facts_pending;
#[path = "../facts_scan.rs"]
mod facts_scan;
#[path = "../facts_sshd.rs"]
mod facts_sshd;
#[path = "../facts_sudo.rs"]
mod facts_sudo;
#[path = "../facts_sysctl.rs"]
mod facts_sysctl;
#[path = "../facts_time_sync.rs"]
mod facts_time_sync;
#[path = "../facts_units.rs"]
mod facts_units;
#[path = "../generated_tests.rs"]
mod generated_tests;
#[path = "../login_shell.rs"]
mod login_shell;
#[path = "../login_shell_generated.rs"]
mod login_shell_generated;
#[path = "../pam_tests.rs"]
mod pam_tests;
#[path = "../plan_block_tests.rs"]
mod plan_block_tests;
#[path = "../recipe_tests.rs"]
mod recipe_tests;
#[path = "../rpmdb_tests.rs"]
mod rpmdb_tests;
#[path = "../rpmver_tests.rs"]
mod rpmver_tests;
#[path = "../sshsig_tests.rs"]
mod sshsig_tests;
#[path = "../sums_tests.rs"]
mod sums_tests;
#[path = "../tables_tests.rs"]
mod tables_tests;
