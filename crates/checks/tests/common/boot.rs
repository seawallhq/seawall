//! The checks of `facts_boot.rs` with their table.

/// The checks of `boot` but `boot-os-supported`: the id, the exposure, whether `baseline` has the
/// check, whether it has a step, the setting of `config_set`, and its reads, each the fact and its
/// argument.
pub type BootRow = (
    &'static str,
    &'static str,
    bool,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
pub const BOOT_CHECKS: [BootRow; 17] = [
    ("boot-apparmor-at-boot", "privilege-escalation", true, false, None, &["kernel_cmdline apparmor", "kernel_cmdline security"]),
    ("boot-apparmor-enforce", "privilege-escalation", false, false, None, &["apparmor"]),
    ("boot-apparmor-installed", "privilege-escalation", true, false, None, &["apparmor"]),
    ("boot-apparmor-no-unconfined", "privilege-escalation", true, false, None, &["apparmor"]),
    ("boot-apt-authenticated", "initial-access", true, false, None, &["apt_setting APT::Get::AllowUnauthenticated", "apt_setting Acquire::AllowInsecureRepositories", "apt_sources_unsigned"]),
    ("boot-apt-remove-unused", "hardening", false, false, None, &["apt_setting Unattended-Upgrade::Remove-Unused-Dependencies"]),
    ("boot-auto-security-updates", "initial-access", true, false, None, &["apt_setting APT::Periodic::Unattended-Upgrade", "apt_setting APT::Periodic::Enable", "package_version unattended-upgrades"]),
    ("boot-banner-issue", "hardening", true, false, None, &["banner issue"]),
    ("boot-banner-issue-net", "hardening", true, false, None, &["banner issue_net"]),
    ("boot-banner-motd", "hardening", true, false, None, &["banner motd"]),
    ("boot-console-lock-tool", "hardening", false, false, None, &["package_version vlock"]),
    ("boot-core-dumps-limited", "privilege-escalation", true, true, Some("limits core-0"), &["limits core"]),
    ("boot-coredump-storage-off", "privilege-escalation", false, true, Some("coredump Storage-none"), &["package_version systemd-coredump", "config_value coredump Storage"]),
    ("boot-fips-mode", "privilege-escalation", false, false, None, &["sysctl crypto.fips_enabled"]),
    ("boot-grub-cfg-perms", "privilege-escalation", true, true, None, &["file_meta grub_cfg"]),
    ("boot-grub-password", "initial-access", false, false, None, &["grub_password"]),
    ("boot-max-logins", "hardening", false, true, Some("limits maxlogins-10"), &["limits maxlogins"]),
];
