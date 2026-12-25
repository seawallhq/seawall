//! The checks of `facts_kernel.rs` with their tables.

/// The checks of `sysctl`: the id, the exposure, whether `baseline` has the check, the key that both
/// reads name, the value that the step sets or `None` for advice only, the clean values and the
/// values that are a finding.
pub type SysctlRow = (
    &'static str,
    &'static str,
    bool,
    &'static str,
    Option<&'static str>,
    &'static [&'static str],
    &'static [&'static str],
);

#[rustfmt::skip]
pub const SYSCTL_CHECKS: [SysctlRow; 36] = [
    ("sysctl-aslr-full", "privilege-escalation", true, "kernel.randomize_va_space", Some("2"), &["2"], &["0", "1"]),
    ("sysctl-bpf-jit-harden", "privilege-escalation", false, "net.core.bpf_jit_harden", Some("2"), &["2"], &["0", "1"]),
    ("sysctl-dmesg-restrict", "privilege-escalation", true, "kernel.dmesg_restrict", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-icmp-bogus-ignored", "hardening", true, "net.ipv4.icmp_ignore_bogus_error_responses", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-icmp-broadcasts-ignored", "hardening", true, "net.ipv4.icmp_echo_ignore_broadcasts", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-ipv4-all-accept-redirects-off", "hardening", true, "net.ipv4.conf.all.accept_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-all-log-martians", "detection", true, "net.ipv4.conf.all.log_martians", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-ipv4-all-rp-filter", "hardening", true, "net.ipv4.conf.all.rp_filter", Some("1"), &["1", "2"], &["0", "3"]),
    ("sysctl-ipv4-all-secure-redirects-off", "hardening", true, "net.ipv4.conf.all.secure_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-all-send-redirects-off", "hardening", true, "net.ipv4.conf.all.send_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-all-source-route-off", "hardening", true, "net.ipv4.conf.all.accept_source_route", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-default-accept-redirects-off", "hardening", true, "net.ipv4.conf.default.accept_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-default-log-martians", "detection", true, "net.ipv4.conf.default.log_martians", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-ipv4-default-rp-filter", "hardening", true, "net.ipv4.conf.default.rp_filter", Some("1"), &["1", "2"], &["0", "3"]),
    ("sysctl-ipv4-default-secure-redirects-off", "hardening", true, "net.ipv4.conf.default.secure_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-default-send-redirects-off", "hardening", true, "net.ipv4.conf.default.send_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-default-source-route-off", "hardening", true, "net.ipv4.conf.default.accept_source_route", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv4-forwarding-off", "hardening", false, "net.ipv4.ip_forward", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-all-accept-ra-off", "hardening", false, "net.ipv6.conf.all.accept_ra", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-all-accept-redirects-off", "hardening", true, "net.ipv6.conf.all.accept_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-all-source-route-off", "hardening", true, "net.ipv6.conf.all.accept_source_route", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-default-accept-ra-off", "hardening", false, "net.ipv6.conf.default.accept_ra", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-default-accept-redirects-off", "hardening", true, "net.ipv6.conf.default.accept_redirects", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-default-source-route-off", "hardening", true, "net.ipv6.conf.default.accept_source_route", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-ipv6-forwarding-off", "hardening", false, "net.ipv6.conf.all.forwarding", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-kexec-off", "privilege-escalation", false, "kernel.kexec_load_disabled", None, &["1"], &["0", "2"]),
    ("sysctl-kptr-restrict", "privilege-escalation", true, "kernel.kptr_restrict", Some("1"), &["1", "2"], &["0"]),
    ("sysctl-protected-fifos", "privilege-escalation", false, "fs.protected_fifos", Some("1"), &["1", "2"], &["0"]),
    ("sysctl-protected-hardlinks", "privilege-escalation", true, "fs.protected_hardlinks", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-protected-regular", "privilege-escalation", false, "fs.protected_regular", Some("2"), &["1", "2"], &["0"]),
    ("sysctl-protected-symlinks", "privilege-escalation", true, "fs.protected_symlinks", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-ptrace-scope", "privilege-escalation", true, "kernel.yama.ptrace_scope", Some("1"), &["1", "2"], &["0"]),
    ("sysctl-suid-dumpable-off", "privilege-escalation", true, "fs.suid_dumpable", Some("0"), &["0"], &["1", "2"]),
    ("sysctl-sysrq-off", "hardening", true, "kernel.sysrq", Some("176"), &["0", "16", "32", "48", "128", "144", "160", "176"], &["1", "438", "0x01b6"]),
    ("sysctl-tcp-syncookies", "initial-access", true, "net.ipv4.tcp_syncookies", Some("1"), &["1"], &["0", "2"]),
    ("sysctl-unprivileged-bpf-off", "privilege-escalation", true, "kernel.unprivileged_bpf_disabled", Some("2"), &["1", "2"], &["0"]),
];

/// The checks of `kmod`: the id, the exposure, whether `baseline` has the check, and the module.
pub type KmodRow = (&'static str, &'static str, bool, &'static str);

#[rustfmt::skip]
pub const KMOD_CHECKS: [KmodRow; 15] = [
    ("kmod-bluetooth-off", "initial-access", false, "bluetooth"),
    ("kmod-cramfs-off", "hardening", true, "cramfs"),
    ("kmod-dccp-off", "initial-access", true, "dccp"),
    ("kmod-firewire-core-off", "privilege-escalation", false, "firewire-core"),
    ("kmod-freevxfs-off", "hardening", true, "freevxfs"),
    ("kmod-hfs-off", "hardening", true, "hfs"),
    ("kmod-hfsplus-off", "hardening", true, "hfsplus"),
    ("kmod-jffs2-off", "hardening", true, "jffs2"),
    ("kmod-overlay-off", "hardening", false, "overlay"),
    ("kmod-rds-off", "initial-access", true, "rds"),
    ("kmod-sctp-off", "initial-access", true, "sctp"),
    ("kmod-squashfs-off", "hardening", false, "squashfs"),
    ("kmod-tipc-off", "initial-access", true, "tipc"),
    ("kmod-udf-off", "hardening", false, "udf"),
    ("kmod-usb-storage-off", "privilege-escalation", true, "usb-storage"),
];
