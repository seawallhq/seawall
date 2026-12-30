//! The checks of `facts_audit.rs` with their table.

/// The checks of `audit`: the id, whether a fix can reverse the finding, the check that it requires,
/// and its reads, each the fact and its argument.
pub type AuditRow = (
    &'static str,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
pub const AUDIT_CHECKS: [AuditRow; 35] = [
    ("audit-active", true, None, &["unit auditd.service", "audit_status", "config_value auditd write_logs", "config_value auditd local_events"]),
    ("audit-admin-space-left-action", false, Some("audit-installed"), &["config_value auditd admin_space_left_action", "config_value auditd admin_space_left", "config_value auditd space_left"]),
    ("audit-aide-audit-tools", false, Some("audit-aide-installed"), &["config_value aide /usr/sbin/auditctl"]),
    ("audit-aide-installed", false, None, &["package_version aide"]),
    ("audit-aide-scheduled", true, Some("audit-aide-installed"), &["unit dailyaidecheck.timer", "file_meta aide_db"]),
    ("audit-backlog-limit", false, None, &["kernel_cmdline audit_backlog_limit"]),
    ("audit-boot-enabled", false, None, &["kernel_cmdline audit"]),
    ("audit-conf-perms", true, None, &["glob_meta audit_conf"]),
    ("audit-disk-error-action", false, Some("audit-installed"), &["config_value auditd disk_error_action"]),
    ("audit-disk-full-action", false, Some("audit-installed"), &["config_value auditd disk_full_action"]),
    ("audit-installed", false, None, &["audit_status"]),
    ("audit-log-dir-perms", true, None, &["file_meta var_log_audit", "config_value auditd log_file"]),
    ("audit-log-files-perms", true, None, &["glob_meta audit_logs", "config_value auditd log_file"]),
    ("audit-max-log-file", true, Some("audit-installed"), &["config_value auditd max_log_file", "config_value auditd write_logs"]),
    ("audit-max-log-file-action", true, Some("audit-installed"), &["config_value auditd max_log_file_action", "config_value auditd num_logs"]),
    ("audit-rules-access", true, Some("audit-active"), &["audit_ruleset access", "audit_ruleset_persisted access"]),
    ("audit-rules-cron", true, Some("audit-active"), &["audit_ruleset cron", "audit_ruleset_persisted cron"]),
    ("audit-rules-delete", true, Some("audit-active"), &["audit_ruleset delete", "audit_ruleset_persisted delete"]),
    ("audit-rules-identity", true, Some("audit-active"), &["audit_ruleset identity", "audit_ruleset_persisted identity"]),
    ("audit-rules-immutable", false, Some("audit-active"), &["audit_status"]),
    ("audit-rules-journal", true, Some("audit-active"), &["audit_ruleset journal", "audit_ruleset_persisted journal"]),
    ("audit-rules-logins", true, Some("audit-active"), &["audit_ruleset logins", "audit_ruleset_persisted logins"]),
    ("audit-rules-mac-policy", true, Some("audit-active"), &["audit_ruleset mac-policy", "audit_ruleset_persisted mac-policy"]),
    ("audit-rules-modules", true, Some("audit-active"), &["audit_ruleset modules", "audit_ruleset_persisted modules"]),
    ("audit-rules-mounts", true, Some("audit-active"), &["audit_ruleset mounts", "audit_ruleset_persisted mounts"]),
    ("audit-rules-perm-mod", true, Some("audit-active"), &["audit_ruleset perm-mod", "audit_ruleset_persisted perm-mod"]),
    ("audit-rules-perm-tools", true, Some("audit-active"), &["audit_ruleset perm-tools", "audit_ruleset_persisted perm-tools"]),
    ("audit-rules-priv-standard", true, Some("audit-active"), &["audit_ruleset priv-standard", "audit_ruleset_persisted priv-standard"]),
    ("audit-rules-session", true, Some("audit-active"), &["audit_ruleset session", "audit_ruleset_persisted session"]),
    ("audit-rules-sudo-log", true, Some("audit-active"), &["audit_ruleset sudo-log", "audit_ruleset_persisted sudo-log"]),
    ("audit-rules-sudoers", true, Some("audit-active"), &["audit_ruleset sudoers", "audit_ruleset_persisted sudoers"]),
    ("audit-rules-system-locale", true, Some("audit-active"), &["audit_ruleset system-locale", "audit_ruleset_persisted system-locale"]),
    ("audit-rules-time-change", true, Some("audit-active"), &["audit_ruleset time-change", "audit_ruleset_persisted time-change"]),
    ("audit-space-left-action", false, Some("audit-installed"), &["config_value auditd space_left_action", "file_meta sendmail"]),
    ("audit-tools-perms", true, None, &["glob_meta audit_tools"]),
];
