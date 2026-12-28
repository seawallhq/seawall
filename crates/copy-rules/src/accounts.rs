//! The account names that say nothing about a person.

use protocol::tables::{ACCOUNTS, NEVER_NOLOGIN};

/// The base accounts of Debian and Ubuntu, then the accounts of well-known public packages.
const KNOWN: [&str; 78] = [
    "_apt",
    "backup",
    "bin",
    "daemon",
    "games",
    "gnats",
    "irc",
    "list",
    "lp",
    "mail",
    "man",
    "news",
    "nobody",
    "proxy",
    "root",
    "sync",
    "sys",
    "uucp",
    "www-data",
    // Packages.
    "Debian-exim",
    "_chrony",
    "_rpc",
    "avahi",
    "bind",
    "clamav",
    "colord",
    "couchdb",
    "dhcpcd",
    "dnsmasq",
    "dovecot",
    "dovenull",
    "elasticsearch",
    "epmd",
    "etcd",
    "fetchmail",
    "ftp",
    "fwupd-refresh",
    "gitlab-runner",
    "grafana",
    "haproxy",
    "influxdb",
    "jenkins",
    "landscape",
    "lxd",
    "memcache",
    "messagebus",
    "mongodb",
    "mosquitto",
    "munin",
    "mysql",
    "nginx",
    "ntp",
    "ntpsec",
    "opendkim",
    "opendmarc",
    "openldap",
    "polkitd",
    "pollinate",
    "postfix",
    "postgres",
    "prometheus",
    "rabbitmq",
    "redis",
    "rtkit",
    "sshd",
    "statd",
    "syslog",
    "systemd-coredump",
    "systemd-network",
    "systemd-oom",
    "systemd-resolve",
    "systemd-timesync",
    "tcpdump",
    "tomcat",
    "tss",
    "unbound",
    "uuidd",
    "zabbix",
];

pub(crate) fn is_known(name: &str) -> bool {
    KNOWN.contains(&name) || ACCOUNTS.contains(&name) || NEVER_NOLOGIN.contains(&name)
}

/// The form of an account name: at most 32 letters, digits, `_`, `.` or `-`, no `-` first, and a
/// `$` only at the end.
pub(crate) fn valid(name: &str) -> bool {
    let body = name.strip_suffix('$').unwrap_or(name);
    name.len() <= 32
        && !body.is_empty()
        && !body.starts_with('-')
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
