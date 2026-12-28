//! The checks of `facts_time.rs` with their table.

/// The checks of `time`: the id, the exposure, whether `baseline` has the check, the unit entry of
/// `service_enable` or `service_disable` for a reversible check, and its reads, each the fact and its
/// argument.
pub type TimeRow = (
    &'static str,
    &'static str,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
pub const TIME_CHECKS: [TimeRow; 7] = [
    ("time-chrony-maxpoll", "hardening", false, None, &["config_value chrony maxpoll", "unit chrony.service"]),
    ("time-chrony-user", "privilege-escalation", true, None, &["config_value chrony user"]),
    ("time-daemon-active", "detection", true, Some("systemd-timesyncd"), &["unit chrony.service", "unit systemd-timesyncd.service"]),
    ("time-one-daemon", "hardening", true, Some("systemd-timesyncd"), &["unit chrony.service", "unit systemd-timesyncd.service"]),
    ("time-rtc-utc", "hardening", true, None, &["time_sync"]),
    ("time-servers-set", "detection", false, None, &["config_value timesyncd NTP", "unit chrony.service", "config_value chrony server"]),
    ("time-synchronised", "detection", true, None, &["time_sync"]),
];
