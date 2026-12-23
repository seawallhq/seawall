//! The checks of `facts_files.rs` with their table.

/// The checks of `files` that read a mode: the id, the exposure, the argument of the read, a path of
/// `glob_meta` (`None` for a check that reads `file_meta`), the type and the widest mode of a clean
/// line, whether the owner must be the one of [`files_owner`], and the groups that are allowed. An
/// empty list of groups means that the check does not read the group.
pub type FilesRow = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    &'static str,
    u32,
    bool,
    &'static [&'static str],
);

#[rustfmt::skip]
pub const FILES_CHECKS: [FilesRow; 24] = [
    ("files-auth-log", "detection", "auth_log", None, "file", 0o640, false, &["adm", "root"]),
    ("files-bin-dirs", "privilege-escalation", "bin_dirs", Some("/usr/local/bin"), "directory", 0o755, true, &[]),
    ("files-cloud-init-log", "detection", "cloud_init_log", None, "file", 0o640, false, &[]),
    ("files-group", "privilege-escalation", "group", None, "file", 0o644, true, &["root"]),
    ("files-group-backup", "privilege-escalation", "group_backup", None, "file", 0o644, true, &["root"]),
    ("files-gshadow", "privilege-escalation", "gshadow", None, "file", 0o640, true, &["root", "shadow"]),
    ("files-gshadow-backup", "privilege-escalation", "gshadow_backup", None, "file", 0o640, true, &["root", "shadow"]),
    ("files-issue", "hardening", "issue", None, "file", 0o644, true, &["root"]),
    ("files-issue-net", "hardening", "issue_net", None, "file", 0o644, true, &["root"]),
    ("files-journal-dirs", "detection", "journal_dirs", Some("/var/log/journal"), "directory", 0o2755, true, &["root", "systemd-journal"]),
    ("files-journal-files", "detection", "journal_files", Some("/var/log/journal/a/system.journal"), "file", 0o640, true, &["root", "systemd-journal"]),
    ("files-journalctl", "detection", "journalctl", None, "file", 0o755, true, &[]),
    ("files-lib-dirs", "privilege-escalation", "lib_dirs", Some("/usr/local/lib"), "directory", 0o755, true, &[]),
    ("files-motd", "hardening", "motd", None, "file", 0o644, true, &["root"]),
    ("files-opasswd", "privilege-escalation", "opasswd", None, "file", 0o600, true, &["root"]),
    ("files-passwd", "privilege-escalation", "passwd", None, "file", 0o644, true, &["root"]),
    ("files-passwd-backup", "privilege-escalation", "passwd_backup", None, "file", 0o644, true, &["root"]),
    ("files-shadow", "privilege-escalation", "shadow", None, "file", 0o640, true, &["root", "shadow"]),
    ("files-shadow-backup", "privilege-escalation", "shadow_backup", None, "file", 0o640, true, &["root", "shadow"]),
    ("files-shells", "hardening", "shells", None, "file", 0o644, true, &["root"]),
    ("files-syslog", "detection", "syslog_file", None, "file", 0o640, true, &["adm", "root"]),
    ("files-tls-private-keys", "privilege-escalation", "ssl_private", Some("/etc/ssl/private/a.key"), "file", 0o640, true, &[]),
    ("files-var-log-dir", "detection", "var_log", None, "directory", 0o775, true, &["root", "syslog"]),
    ("files-wtmp-btmp", "detection", "login_records", Some("/var/log/wtmp"), "file", 0o664, false, &["root", "utmp"]),
];
