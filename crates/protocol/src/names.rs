//! The names of units, programs, files, folders and PAM services that differ between the families of
//! distributions. Each such name stands in this file and in no other product code. The one exception
//! is the order of the unit in `by_hand.rs`, which names the network services of every system. A unit that
//! Seawall installs has the same name everywhere, so it needs no row.
//!
//! A family that has no such name has `None` in its row. A read of it is then an error, and never
//! "absent": a name that a system does not have says nothing about what it runs.
//!
//! [`family_of`] is the one place that chooses the names of a system.

use crate::parse::os_release;
use crate::release::{Family, release_of};

/// A value for each family. A row does not compile before somebody decides about both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByFamily<T> {
    /// The value on Debian and Ubuntu.
    pub debian: T,
    /// The value in the Red Hat family, or `None` when it has none.
    pub red_hat: Option<T>,
}

impl<T: Copy + PartialEq> ByFamily<T> {
    /// The value for a family. `None` for a family that has none. For a family that could not be read,
    /// there is a value only when both families have the same one.
    pub fn get(self, family: Option<Family>) -> Option<T> {
        match family {
            Some(Family::Debian) => Some(self.debian),
            Some(Family::RedHat) => self.red_hat,
            None => self.red_hat.filter(|value| *value == self.debian),
        }
    }
}

/// A value that is the same in each family.
pub const fn both<T: Copy>(value: T) -> ByFamily<T> {
    ByFamily {
        debian: value,
        red_hat: Some(value),
    }
}

/// A value for Debian and Ubuntu, and another one for the Red Hat family.
const fn differs<T>(debian: T, red_hat: T) -> ByFamily<T> {
    ByFamily {
        debian,
        red_hat: Some(red_hat),
    }
}

/// A value that the Red Hat family does not have.
const fn debian_only<T>(debian: T) -> ByFamily<T> {
    ByFamily {
        debian,
        red_hat: None,
    }
}

/// The family whose names a system has, from a value of `os_release` or from its id alone. Another
/// distribution gets the names of Debian, which Seawall always used for it.
pub fn family_of(value: &str) -> Family {
    Family::of(value).unwrap_or(Family::Debian)
}

/// The family of the system with this text of `/etc/os-release`, from its `ID` line alone. `None`
/// when the line is missing, repeated or malformed.
pub fn family_of_file(text: &str) -> Option<Family> {
    os_release::id(text).map(family_of)
}

// --- Units --------------------------------------------------------------------------------------

/// The names of the SSH server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshNames {
    /// The unit that runs it, and that a fix reloads.
    pub service: &'static str,
    /// The unit that starts it for a connection.
    pub socket: &'static str,
    /// The reason of a reload that failed.
    pub reload_failed: &'static str,
}

impl SshNames {
    /// Whether the unit runs or starts the SSH server.
    pub fn has(&self, unit: &str) -> bool {
        unit == self.service || unit == self.socket
    }
}

const SSH_DEBIAN: SshNames = SshNames {
    service: "ssh.service",
    socket: "ssh.socket",
    reload_failed: "systemctl try-reload-or-restart ssh.service failed",
};

const SSH_RED_HAT: SshNames = SshNames {
    service: "sshd.service",
    socket: "sshd.socket",
    reload_failed: "systemctl try-reload-or-restart sshd.service failed",
};

/// The names of the SSH server of a family. Each family has one.
pub const fn ssh(family: Family) -> SshNames {
    match family {
        Family::Debian => SSH_DEBIAN,
        Family::RedHat => SSH_RED_HAT,
    }
}

/// The scheduler of `/etc/crontab`.
pub const CRON: ByFamily<&str> = differs("cron.service", "crond.service");
/// The time daemon chrony.
pub const CHRONY: ByFamily<&str> = differs("chrony.service", "chronyd.service");
/// The timer of the daily check of AIDE.
pub const AIDE_TIMER: ByFamily<&str> = differs("dailyaidecheck.timer", "aide-check.timer");
/// The unit that holds the DHCP client of an interface.
pub const NETWORK: ByFamily<&str> = differs("networking.service", "NetworkManager.service");

/// The units that a check of `checks-library` or a list of this repository names. In the Red Hat
/// family, the fact `unit` answers only a name of this list ([`answers_unit`]).
pub const UNITS: &[ByFamily<&str>] = &[
    differs(SSH_DEBIAN.service, SSH_RED_HAT.service),
    differs(SSH_DEBIAN.socket, SSH_RED_HAT.socket),
    CRON,
    CHRONY,
    AIDE_TIMER,
    NETWORK,
    differs("apache2.service", "httpd.service"),
    differs("smbd.service", "smb.service"),
    differs("nmbd.service", "nmb.service"),
    differs("rsync.service", "rsyncd.service"),
    differs("kdump-tools.service", "kdump.service"),
    differs("inetutils-telnetd.socket", "telnet.socket"),
    differs("kea-dhcp4-server.service", "kea-dhcp4.service"),
    differs("kea-dhcp6-server.service", "kea-dhcp6.service"),
    debian_only("apport.service"),
    debian_only("gdm3.service"),
    debian_only("inetd.service"),
    debian_only("inetutils-inetd.service"),
    debian_only("isc-dhcp-server.service"),
    debian_only("isc-dhcp-server6.service"),
    debian_only("samba-ad-dc.service"),
    // The Red Hat family has another directory server in its own repositories.
    debian_only("slapd.service"),
    // The Red Hat family has a service and a socket for TFTP, so no single name stands for it.
    debian_only("tftpd-hpa.service"),
    debian_only("xinetd.service"),
    debian_only("ypserv.service"),
    both("auditd.service"),
    both("autofs.service"),
    both("avahi-daemon.service"),
    both("avahi-daemon.socket"),
    both("bluetooth.service"),
    both("ctrl-alt-del.target"),
    both("cups.service"),
    both("cups.socket"),
    both("dnsmasq.service"),
    both("dovecot.service"),
    both("dovecot.socket"),
    both("gdm.service"),
    both("lightdm.service"),
    both("logrotate.timer"),
    both("named.service"),
    both("nfs-server.service"),
    both("nftables.service"),
    both("nginx.service"),
    both("proftpd.service"),
    both("proftpd.socket"),
    both("pure-ftpd.service"),
    both("rpcbind.service"),
    both("rpcbind.socket"),
    both("rsyslog.service"),
    both("sddm.service"),
    both("snmpd.service"),
    both("squid.service"),
    both("systemd-journal-remote.socket"),
    both("systemd-journald.service"),
    both("systemd-networkd.service"),
    both("systemd-resolved.service"),
    both("systemd-timesyncd.service"),
    both("vsftpd.service"),
];

/// Whether the fact `unit` answers this name on a system of the family. systemd says `not-found` for
/// a unit that has another name there, and a check would read that as clean. So in the Red Hat family
/// only a name of [`UNITS`] has an answer. On Debian and Ubuntu, each name has one. For a family that
/// could not be read, only a name that both families have.
pub fn answers_unit(name: &str, family: Option<Family>) -> bool {
    family == Some(Family::Debian) || UNITS.iter().any(|unit| unit.get(family) == Some(name))
}

// --- Programs -----------------------------------------------------------------------------------

/// `ss`. A Debian system whose `/usr` is not merged has it only in `/bin`.
pub const SS: ByFamily<&str> = differs("/bin/ss", "/usr/sbin/ss");
/// `dpkg-query`.
pub const DPKG_QUERY: ByFamily<&str> = debian_only("/usr/bin/dpkg-query");
/// `dpkg`.
pub const DPKG: ByFamily<&str> = debian_only("/usr/bin/dpkg");
/// `apt-config`.
pub const APT_CONFIG: ByFamily<&str> = debian_only("/usr/bin/apt-config");
/// `aa-status`.
pub const AA_STATUS: ByFamily<&str> = debian_only("/usr/sbin/aa-status");

// --- Files and folders --------------------------------------------------------------------------

/// The log of logins and `sudo`.
pub const AUTH_LOG: ByFamily<&str> = differs("/var/log/auth.log", "/var/log/secure");
/// The general system log.
pub const SYSLOG_FILE: ByFamily<&str> = differs("/var/log/syslog", "/var/log/messages");
/// The generated configuration of GRUB.
pub const GRUB_CFG: ByFamily<&str> = differs("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg");
/// The file that `grub2-setpassword` writes and that [`GRUB_CFG`] of the Red Hat family reads. Debian and
/// Ubuntu have no such file, and that is known, so their value is `None` and no error.
pub const GRUB_USER_CFG: ByFamily<Option<&str>> = differs(None, Some("/boot/grub2/user.cfg"));
/// The file that bash reads for each interactive shell.
pub const SYSTEM_BASHRC: ByFamily<&str> = differs("/etc/bash.bashrc", "/etc/bashrc");
/// The main file of chrony, as the paths of a configuration file.
pub const CHRONY_CONF: ByFamily<&[&str]> =
    differs(&["/etc/chrony/chrony.conf"], &["/etc/chrony.conf"]);
/// The main file of AIDE, as the paths of a configuration file.
pub const AIDE_CONF: ByFamily<&[&str]> = differs(&["/etc/aide/aide.conf"], &["/etc/aide.conf"]);
/// The database that AIDE compares the files with, as the packaged configuration names it.
pub const AIDE_DB: ByFamily<&str> = debian_only("/var/lib/aide/aide.db");
/// The main list of the package sources of APT.
pub const APT_SOURCES: ByFamily<&str> = debian_only("/etc/apt/sources.list");
/// The folder of the other lists of APT.
pub const APT_SOURCES_D: ByFamily<&str> = debian_only("/etc/apt/sources.list.d");
/// The folder of the package lists that APT fetched.
pub const APT_LISTS: ByFamily<&str> = debian_only("/var/lib/apt/lists");
/// The status of every package of dpkg.
pub const DPKG_STATUS: ByFamily<&str> = debian_only("/var/lib/dpkg/status");
/// The folder of dpkg's journal: the changes that are not in the status file yet, in files whose
/// names are numbers.
pub const DPKG_JOURNAL: ByFamily<&str> = debian_only("/var/lib/dpkg/updates");
/// The folder of the file lists and the checksum lists of dpkg's packages.
pub const DPKG_INFO: ByFamily<&str> = debian_only("/var/lib/dpkg/info");
/// The files that dpkg puts at another place than their package says.
pub const DPKG_DIVERSIONS: ByFamily<&str> = debian_only("/var/lib/dpkg/diversions");

/// The folder of the RPM database on a release of the Red Hat family, such as `rocky 9.9`. It differs
/// between the releases of the family, so it has no row. `None` for every other release.
pub fn rpm_database(release: &str) -> Option<&'static str> {
    let release = release_of(release);
    let major = release.split_once(' ').map(|(_, major)| major);
    match (Family::of(release)?, major?) {
        (Family::RedHat, "9") => Some("/var/lib/rpm"),
        // `/var/lib/rpm` is a link there, and the helper refuses links.
        (Family::RedHat, "10") => Some("/usr/lib/sysimage/rpm"),
        _ => None,
    }
}

/// The folder of the added settings of chrony.
pub const CHRONY_CONF_D: ByFamily<&str> = debian_only("/etc/chrony/conf.d");
/// The folder of the added time servers of chrony.
pub const CHRONY_SOURCES_D: ByFamily<&str> = debian_only("/etc/chrony/sources.d");
/// The folder of the added rules of AIDE.
pub const AIDE_CONF_D: ByFamily<&str> = debian_only("/etc/aide/aide.conf.d");
/// The folder of private TLS keys.
pub const SSL_PRIVATE: ByFamily<&str> = differs("/etc/ssl/private", "/etc/pki/tls/private");
/// [`SSL_PRIVATE`] and what is in it, as the patterns of a glob id.
pub const SSL_PRIVATE_FILES: ByFamily<&[&str]> = differs(
    &["/etc/ssl/private", "/etc/ssl/private/*"],
    &["/etc/pki/tls/private", "/etc/pki/tls/private/*"],
);

// --- PAM services -------------------------------------------------------------------------------

/// The shared PAM services that check a password at a login.
pub const PAM_AUTH: ByFamily<&[&str]> =
    differs(&["common-auth"], &["system-auth", "password-auth"]);
/// The shared PAM services that set a new password.
pub const PAM_PASSWORD: ByFamily<&[&str]> =
    differs(&["common-password"], &["system-auth", "password-auth"]);
