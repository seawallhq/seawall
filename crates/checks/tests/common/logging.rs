//! The checks of `facts_logging.rs` with their table.

/// The checks of `logging`: the id, the exposure, whether `baseline` has the check, its fix and its
/// reads, each the fact and its argument.
pub type LoggingRow = (
    &'static str,
    &'static str,
    bool,
    LoggingFix,
    &'static [&'static str],
);

/// The fix of a check of `logging`: the setting of `config_set`, the unit entry of `service_disable`
/// or `service_enable`, or advice only.
#[derive(Clone, Copy)]
pub enum LoggingFix {
    Setting(&'static str),
    Unit(&'static str),
    Advice,
}

#[rustfmt::skip]
pub const LOGGING_CHECKS: [LoggingRow; 10] = [
    ("logging-forward-to-syslog", "detection", true, LoggingFix::Setting("journald ForwardToSyslog-yes"), &["config_value journald ForwardToSyslog", "unit rsyslog.service"]),
    ("logging-journal-remote-off", "initial-access", true, LoggingFix::Unit("journal-remote"), &["unit systemd-journal-remote.socket"]),
    ("logging-journald-active", "detection", true, LoggingFix::Advice, &["unit systemd-journald.service"]),
    ("logging-journald-compress", "hardening", true, LoggingFix::Setting("journald Compress-yes"), &["config_value journald Compress"]),
    ("logging-journald-persistent", "detection", true, LoggingFix::Setting("journald Storage-persistent"), &["config_value journald Storage"]),
    ("logging-logrotate-present", "hardening", true, LoggingFix::Unit("logrotate-timer"), &["unit logrotate.timer"]),
    ("logging-remote-host", "detection", false, LoggingFix::Advice, &["config_value rsyslog action_omfwd", "config_value rsyslog action_omrelp", "config_value journal_upload URL"]),
    ("logging-rsyslog-active", "detection", true, LoggingFix::Unit("rsyslog"), &["unit rsyslog.service"]),
    ("logging-rsyslog-file-mode", "detection", true, LoggingFix::Setting("rsyslog FileCreateMode-0640"), &["config_value rsyslog $FileCreateMode"]),
    ("logging-rsyslog-no-listen", "initial-access", true, LoggingFix::Advice, &["config_value rsyslog input_imtcp", "config_value rsyslog input_imudp", "config_value rsyslog input_imptcp", "config_value rsyslog input_imrelp", "config_value rsyslog input_imgssapi", "config_value rsyslog input_imdtls", "config_value rsyslog input_imczmq"]),
];
