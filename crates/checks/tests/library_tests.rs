//! Tests of the check library: the built-in area files of checks-library/ (their checks, what
//! the test range plants, range/README.md and range/machines.toml) and the library API.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use protocol::parse::{FileMeta, config, passwd_shadow, shell_settings};

use checks::{
    ACCOUNTS, Check, CheckLine, Class, Comparison, Context, Cover, Covers, Evaluation, Fact,
    FindingItem, FormatError, HealthSpec, Library, NoPlan, PlanInputs, ReadKey, ReadOutcome,
    RequirementState, State, StepType, Unexpected, counts_as_accepted, library,
};

/// The day of an evaluation that does not read the day.
const TODAY: &str = "2026-12-22";

/// The releases that every check lists.
const RELEASES: [&str; 4] = ["debian 13", "ubuntu 24.04", "debian 12", "ubuntu 22.04"];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The built-in library.
fn built_in() -> Library {
    Library::built_in().unwrap_or_else(|e| panic!("{e}"))
}

/// A check of the built-in library.
fn get(library: &Library, id: &str) -> Check {
    library
        .check(id)
        .unwrap_or_else(|| panic!("no check {id}"))
        .clone()
}

/// The state, the reason and the item keys of a check on a target of this distribution, with
/// one complete value for each read.
fn state_of(
    check: &Check,
    distribution: &str,
    values: &[(ReadKey, &str)],
) -> (State, Option<String>, Vec<String>) {
    let reads: BTreeMap<ReadKey, ReadOutcome> = values
        .iter()
        .map(|(k, v)| (k.clone(), ReadOutcome::Complete(v.to_string())))
        .collect();
    let requirements = BTreeMap::new();
    let e = check.evaluate(&Context {
        distribution: Some(distribution),
        reads: &reads,
        requirements: &requirements,
        today: TODAY,
    });
    (
        e.state,
        e.reason,
        e.items.into_iter().map(|i| i.key).collect(),
    )
}

/// The checks of `ssh` that read `sshd_option` or `sshd_match_keywords`: the id, the exposure,
/// whether `baseline` has the check, the setting of its `sshd_set` step (`None` for a check that
/// gives advice only) and the keywords that it reads. The one check with no keyword reads
/// `sshd_match_keywords`.
type SshRow = (
    &'static str,
    &'static str,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
const SSHD_CHECKS: [SshRow; 27] = [
    ("ssh-access-limited", "initial-access", true, None, &["allowusers", "allowgroups", "denyusers", "denygroups"]),
    ("ssh-banner", "hardening", true, Some("banner-issue-net"), &["banner"]),
    ("ssh-ciphers-fips", "initial-access", false, Some("ciphers-fips"), &["ciphers"]),
    ("ssh-ciphers-no-weak", "initial-access", true, Some("ciphers-no-weak"), &["ciphers"]),
    ("ssh-client-alive-count", "hardening", false, Some("clientalivecountmax-1"), &["clientalivecountmax"]),
    ("ssh-client-alive-interval", "hardening", true, Some("clientaliveinterval-300"), &["clientaliveinterval"]),
    ("ssh-empty-passwords-off", "initial-access", true, Some("permitemptypasswords-no"), &["permitemptypasswords"]),
    ("ssh-gssapi-off", "initial-access", false, Some("gssapiauthentication-no"), &["gssapiauthentication"]),
    ("ssh-hostbased-off", "initial-access", true, Some("hostbasedauthentication-no"), &["hostbasedauthentication"]),
    ("ssh-ignore-rhosts", "initial-access", true, Some("ignorerhosts-yes"), &["ignorerhosts"]),
    ("ssh-kex-fips", "initial-access", false, Some("kexalgorithms-fips"), &["kexalgorithms"]),
    ("ssh-kex-no-weak", "initial-access", true, Some("kexalgorithms-no-weak"), &["kexalgorithms"]),
    ("ssh-log-level", "detection", true, Some("loglevel-verbose"), &["loglevel"]),
    ("ssh-login-grace-time", "initial-access", true, Some("logingracetime-60"), &["logingracetime"]),
    ("ssh-macs-fips", "initial-access", false, Some("macs-fips"), &["macs"]),
    ("ssh-macs-no-weak", "initial-access", true, Some("macs-no-weak"), &["macs"]),
    ("ssh-match-overrides", "initial-access", false, None, &[]),
    ("ssh-max-auth-tries", "initial-access", true, Some("maxauthtries-4"), &["maxauthtries"]),
    ("ssh-max-sessions", "hardening", true, Some("maxsessions-10"), &["maxsessions"]),
    ("ssh-max-startups", "initial-access", true, Some("maxstartups-10-30-60"), &["maxstartups"]),
    ("ssh-pubkey-auth", "initial-access", true, Some("pubkeyauthentication-yes"), &["pubkeyauthentication"]),
    ("ssh-root-login-off", "initial-access", true, Some("permitrootlogin-no"), &["permitrootlogin"]),
    ("ssh-tcp-forwarding-off", "initial-access", false, Some("allowtcpforwarding-no"), &["allowtcpforwarding"]),
    ("ssh-use-pam", "initial-access", true, Some("usepam-yes"), &["usepam"]),
    ("ssh-user-environment-off", "privilege-escalation", true, Some("permituserenvironment-no"), &["permituserenvironment"]),
    ("ssh-x11-forwarding-off", "initial-access", true, Some("x11forwarding-no"), &["x11forwarding"]),
    ("ssh-x11-localhost", "hardening", false, Some("x11uselocalhost-yes"), &["x11uselocalhost"]),
];

/// The checks of `services`: the id, the exposure, whether `baseline` has the check, the
/// `units_disable` entry of its `service_disable` step (`None` for a check that gives advice only)
/// and its reads, each the fact and its argument.
type ServiceRow = (
    &'static str,
    &'static str,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
const SERVICE_CHECKS: [ServiceRow; 36] = [
    ("package-ftp-client-absent", "initial-access", true, None, &["package_version ftp", "package_version tnftp"]),
    ("package-ldap-client-absent", "hardening", false, None, &["package_version ldap-utils"]),
    ("package-nis-client-absent", "initial-access", true, None, &["package_version nis", "package_version ypbind-mt"]),
    ("package-prelink-absent", "privilege-escalation", true, None, &["package_version prelink"]),
    ("package-rsh-client-absent", "initial-access", true, None, &["package_version rsh-client", "package_version rsh-redone-client"]),
    ("package-talk-absent", "hardening", true, None, &["package_version talk", "package_version ntalk"]),
    ("package-telnet-client-absent", "initial-access", true, None, &["package_version telnet", "package_version inetutils-telnet"]),
    ("service-apport-off", "hardening", true, Some("apport"), &["unit apport.service"]),
    ("service-autofs-off", "hardening", false, Some("autofs"), &["unit autofs.service"]),
    ("service-avahi-off", "initial-access", true, Some("avahi"), &["unit avahi-daemon.service", "unit avahi-daemon.socket"]),
    ("service-bluetooth-off", "initial-access", true, Some("bluetooth"), &["unit bluetooth.service"]),
    ("service-ctrl-alt-del-off", "hardening", true, Some("ctrl-alt-del"), &["unit ctrl-alt-del.target"]),
    ("service-cups-off", "initial-access", true, Some("cups"), &["unit cups.service", "unit cups.socket"]),
    ("service-dhcp-server-off", "initial-access", true, Some("dhcp-server"), &["unit isc-dhcp-server.service", "unit isc-dhcp-server6.service", "unit kea-dhcp4-server.service", "unit kea-dhcp6-server.service"]),
    ("service-dns-server-off", "initial-access", true, Some("dns-server"), &["unit named.service"]),
    ("service-dnsmasq-off", "initial-access", true, Some("dnsmasq"), &["unit dnsmasq.service"]),
    ("service-failed-units", "detection", true, None, &["active_units"]),
    ("service-ftp-server-off", "initial-access", true, Some("ftp-server"), &["unit proftpd.service", "unit proftpd.socket", "unit pure-ftpd.service", "unit vsftpd.service"]),
    ("service-inetd-off", "initial-access", true, Some("inetd"), &["unit inetd.service", "unit inetutils-inetd.service", "unit xinetd.service"]),
    ("service-kdump-off", "hardening", false, Some("kdump"), &["unit kdump-tools.service"]),
    ("service-ldap-server-off", "initial-access", true, Some("ldap-server"), &["unit slapd.service"]),
    ("service-mail-imap-off", "initial-access", true, Some("mail-imap"), &["unit dovecot.service", "unit dovecot.socket"]),
    ("service-mta-local-only", "initial-access", true, None, &["listening_ports"]),
    ("service-nfs-server-off", "initial-access", true, Some("nfs-server"), &["unit nfs-server.service"]),
    ("service-nis-server-off", "initial-access", true, Some("nis-server"), &["unit ypserv.service"]),
    ("service-restart-loop", "detection", false, None, &["active_units"]),
    ("service-rpcbind-off", "initial-access", true, Some("rpcbind"), &["unit rpcbind.service", "unit rpcbind.socket"]),
    ("service-rsync-server-off", "initial-access", true, Some("rsync-server"), &["unit rsync.service"]),
    ("service-samba-off", "initial-access", true, Some("samba"), &["unit smbd.service", "unit nmbd.service", "unit samba-ad-dc.service"]),
    ("service-snmp-off", "initial-access", true, Some("snmp"), &["unit snmpd.service"]),
    ("service-ssh-active", "initial-access", true, None, &["unit ssh.service"]),
    ("service-telnet-server-off", "initial-access", true, Some("telnet-server"), &["unit inetutils-telnetd.socket"]),
    ("service-tftp-server-off", "initial-access", true, Some("tftp-server"), &["unit tftpd-hpa.service"]),
    ("service-web-proxy-off", "initial-access", true, Some("web-proxy"), &["unit squid.service"]),
    ("service-web-server-off", "initial-access", false, Some("web-server"), &["unit apache2.service", "unit nginx.service"]),
    ("service-x-display-manager-off", "initial-access", true, Some("x-display-manager"), &["unit gdm.service", "unit gdm3.service", "unit lightdm.service", "unit sddm.service"]),
];

/// The checks of `accounts` that read a fact of the account and login files, or a key of a
/// configuration file: the id, the exposure, whether `baseline` has the check, the step type of its
/// fix with the setting (`None` for a check that gives advice only) and its reads. The helper
/// performs none of the step types.
type AccountRow = (
    &'static str,
    &'static str,
    bool,
    Option<(StepType, Option<&'static str>)>,
    &'static str,
);

#[rustfmt::skip]
const ACCOUNT_CHECKS: [AccountRow; 31] = [
    ("accounts-duplicate-name", "privilege-escalation", true, None, "accounts"),
    ("accounts-duplicate-uid", "privilege-escalation", true, None, "accounts"),
    ("accounts-empty-password", "initial-access", true, Some((StepType::AccountLockEmpty, None)), "accounts"),
    ("accounts-encrypt-method", "privilege-escalation", true, Some((StepType::ConfigSet, Some("login_defs ENCRYPT_METHOD-YESCRYPT"))), "config_value login_defs ENCRYPT_METHOD"),
    ("accounts-existing-inactive", "hardening", false, None, "accounts"),
    ("accounts-existing-max-age", "hardening", false, None, "accounts"),
    ("accounts-existing-min-age", "hardening", false, None, "accounts"),
    ("accounts-gid-exists", "hardening", true, None, "accounts"),
    ("accounts-home-exists", "hardening", true, None, "accounts"),
    ("accounts-home-owner-mode", "privilege-escalation", true, None, "accounts"),
    ("accounts-inactive", "hardening", false, Some((StepType::ConfigSet, Some("useradd_defaults INACTIVE-45"))), "config_value useradd_defaults INACTIVE"),
    ("accounts-invalid-shell-locked", "privilege-escalation", false, None, "accounts"),
    ("accounts-last-change-past", "hardening", true, None, "accounts"),
    ("accounts-nologin-not-in-shells", "hardening", false, None, "shells"),
    ("accounts-pass-max-days", "hardening", false, Some((StepType::ConfigSet, Some("login_defs PASS_MAX_DAYS-365"))), "config_value login_defs PASS_MAX_DAYS"),
    ("accounts-pass-min-days", "hardening", false, Some((StepType::ConfigSet, Some("login_defs PASS_MIN_DAYS-1"))), "config_value login_defs PASS_MIN_DAYS"),
    ("accounts-pass-warn-age", "hardening", true, Some((StepType::ConfigSet, Some("login_defs PASS_WARN_AGE-7"))), "config_value login_defs PASS_WARN_AGE"),
    ("accounts-password-shadowed", "initial-access", true, None, "accounts"),
    ("accounts-root-gid0", "privilege-escalation", true, None, "accounts"),
    ("accounts-root-locked", "initial-access", false, None, "accounts"),
    ("accounts-root-locked-or-set", "initial-access", true, None, "accounts"),
    ("accounts-root-path", "privilege-escalation", true, None, "root_path"),
    ("accounts-root-umask", "hardening", false, None, "shell_settings"),
    ("accounts-shadow-group-empty", "privilege-escalation", true, None, "groups, accounts"),
    ("accounts-shell-timeout", "hardening", false, None, "shell_settings"),
    ("accounts-system-no-shell", "privilege-escalation", false, Some((StepType::AccountNologin, None)), "accounts"),
    ("accounts-uid0-only-root", "privilege-escalation", true, None, "accounts"),
    ("accounts-umask-login-defs", "hardening", false, Some((StepType::ConfigSet, Some("login_defs UMASK-027"))), "config_value login_defs UMASK"),
    ("groups-duplicate-gid", "hardening", true, None, "groups"),
    ("groups-duplicate-name", "hardening", true, None, "groups"),
    ("groups-gid0-only-root", "privilege-escalation", true, None, "groups"),
];

/// The checks of `files` that read a mode: the id, the exposure, the argument of the read, a path of
/// `glob_meta` (`None` for a check that reads `file_meta`), the type and the widest mode of a clean
/// line, whether the owner must be the one of [`files_owner`], and the groups that are allowed. An
/// empty list of groups means that the check does not read the group.
type FilesRow = (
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
const FILES_CHECKS: [FilesRow; 24] = [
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

/// The owner that a check of `files` allows on a distribution.
fn files_owner(id: &str, distribution: &str) -> &'static str {
    match (id, distribution) {
        ("files-syslog", "ubuntu 24.04" | "ubuntu 22.04") => "syslog",
        _ => "root",
    }
}

/// The checks of `logging`: the id, the exposure, whether `baseline` has the check, its fix and its
/// reads, each the fact and its argument.
type LoggingRow = (
    &'static str,
    &'static str,
    bool,
    LoggingFix,
    &'static [&'static str],
);

/// The fix of a check of `logging`: the setting of `config_set`, the unit entry of `service_disable`
/// or `service_enable`, or advice only.
#[derive(Clone, Copy)]
enum LoggingFix {
    Setting(&'static str),
    Unit(&'static str),
    Advice,
}

#[rustfmt::skip]
const LOGGING_CHECKS: [LoggingRow; 10] = [
    ("logging-forward-to-syslog", "detection", true, LoggingFix::Setting("journald ForwardToSyslog-yes"), &["config_value journald ForwardToSyslog", "unit rsyslog.service"]),
    ("logging-journal-remote-off", "initial-access", true, LoggingFix::Unit("journal-remote"), &["unit systemd-journal-remote.socket"]),
    ("logging-journald-active", "detection", true, LoggingFix::Advice, &["unit systemd-journald.service"]),
    ("logging-journald-compress", "hardening", true, LoggingFix::Setting("journald Compress-yes"), &["config_value journald Compress"]),
    ("logging-journald-persistent", "detection", true, LoggingFix::Setting("journald Storage-persistent"), &["config_value journald Storage"]),
    ("logging-logrotate-present", "hardening", true, LoggingFix::Unit("logrotate-timer"), &["unit logrotate.timer"]),
    ("logging-remote-host", "detection", false, LoggingFix::Advice, &["config_value rsyslog action_omfwd", "config_value journal_upload URL"]),
    ("logging-rsyslog-active", "detection", true, LoggingFix::Unit("rsyslog"), &["unit rsyslog.service"]),
    ("logging-rsyslog-file-mode", "detection", true, LoggingFix::Setting("rsyslog FileCreateMode-0640"), &["config_value rsyslog $FileCreateMode"]),
    ("logging-rsyslog-no-listen", "initial-access", true, LoggingFix::Advice, &["config_value rsyslog input_imtcp", "config_value rsyslog input_imudp"]),
];

/// The checks of `pam`: the id, the exposure, whether `baseline` has the check, and the setting of its
/// `config_set` step (`None` for a check that gives advice only).
#[rustfmt::skip]
const PAM_CHECKS: [(&str, &str, bool, Option<&str>); 21] = [
    ("pam-faildelay", "hardening", false, None),
    ("pam-faillock-audit", "detection", false, Some("faillock audit")),
    ("pam-faillock-deny", "initial-access", true, Some("faillock deny-5")),
    ("pam-faillock-interval", "hardening", false, Some("faillock fail_interval-900")),
    ("pam-faillock-present", "initial-access", true, None),
    ("pam-faillock-root", "hardening", false, Some("faillock even_deny_root")),
    ("pam-faillock-unlock-time", "hardening", true, Some("faillock unlock_time-900")),
    ("pam-lastlog", "detection", false, None),
    ("pam-nullok-off", "initial-access", true, None),
    ("pam-pwhistory-present", "hardening", false, None),
    ("pam-pwquality-classes", "hardening", false, Some("pwquality minclass-4")),
    ("pam-pwquality-dictcheck", "hardening", true, Some("pwquality dictcheck-1")),
    ("pam-pwquality-difok", "hardening", false, Some("pwquality difok-8")),
    ("pam-pwquality-enforcing", "hardening", true, Some("pwquality enforcing-1")),
    ("pam-pwquality-maxrepeat", "hardening", false, Some("pwquality maxrepeat-3")),
    ("pam-pwquality-maxsequence", "hardening", false, Some("pwquality maxsequence-3")),
    ("pam-pwquality-minlen", "hardening", true, Some("pwquality minlen-14")),
    ("pam-pwquality-present", "privilege-escalation", true, None),
    ("pam-pwquality-root", "hardening", false, Some("pwquality enforce_for_root")),
    ("pam-unix-present", "initial-access", true, None),
    ("pam-unix-strong-hash", "privilege-escalation", true, None),
];

#[test]
fn the_checks_of_each_profile() {
    let library = built_in();
    // The checks that are not in `SSHD_CHECKS`, `SERVICE_CHECKS`, `ACCOUNT_CHECKS`, `PAM_CHECKS` or
    // `LOGGING_CHECKS`.
    const BOTH: &[&str] = &["baseline", "strict"];
    const STRICT: &[&str] = &["strict"];
    let (reversible, human_only) = (Class::Reversible, Class::HumanOnly);
    let (access, hardening) = ("initial-access", "hardening");
    let escalation = "privilege-escalation";
    let (findings, always) = ("findings", "always");
    // The id, the area, the class, the profiles, the exposure and the retest key, in id order.
    let mut rows = vec![
        (
            "boot-os-supported",
            "boot",
            human_only,
            BOTH,
            access,
            always,
        ),
        (
            "at-allow-exists",
            "cron",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "at-files-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-active",
            "cron",
            reversible,
            BOTH,
            "detection",
            findings,
        ),
        (
            "cron-allow-exists",
            "cron",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "cron-allow-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-crontab-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-d-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-daily-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-hourly-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-monthly-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-weekly-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "default-account-unlocked",
            "accounts",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "files-hosts-equiv",
            "files",
            human_only,
            BOTH,
            access,
            findings,
        ),
        (
            "firewall-default-drop",
            "firewall",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "firewall-loopback-only-local",
            "firewall",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "firewall-one-manager",
            "firewall",
            human_only,
            BOTH,
            hardening,
            findings,
        ),
        (
            "firewall-open-ports-ruled",
            "firewall",
            human_only,
            STRICT,
            access,
            findings,
        ),
        (
            "firewall-seawall-tables-loaded",
            "firewall",
            human_only,
            BOTH,
            access,
            always,
        ),
        (
            "firewall-ufw-rate-limit",
            "firewall",
            human_only,
            STRICT,
            access,
            findings,
        ),
        (
            "firewall-unexpected-listener",
            "firewall",
            human_only,
            BOTH,
            access,
            findings,
        ),
        (
            "management-port-public",
            "firewall",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "package-below-fixed",
            "packages",
            human_only,
            BOTH,
            access,
            always,
        ),
        (
            "ssh-client-ciphers-fips",
            "ssh",
            human_only,
            STRICT,
            hardening,
            findings,
        ),
        (
            "ssh-client-macs-fips",
            "ssh",
            human_only,
            STRICT,
            hardening,
            findings,
        ),
        (
            "ssh-config-perms",
            "ssh",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "ssh-dropin-perms",
            "ssh",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "ssh-host-private-keys",
            "ssh",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "ssh-host-public-keys",
            "ssh",
            reversible,
            BOTH,
            hardening,
            findings,
        ),
        (
            "ssh-password-login",
            "ssh",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "su-restricted",
            "sudo",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "sudo-all-rules-listed",
            "sudo",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "sudo-installed",
            "sudo",
            human_only,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-logfile",
            "sudo",
            reversible,
            BOTH,
            "detection",
            findings,
        ),
        (
            "sudo-no-authenticate",
            "sudo",
            human_only,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-nopasswd-rules",
            "sudo",
            human_only,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-timestamp-timeout",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-use-pty",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudoers-dropin-perms",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudoers-perms",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
    ];
    rows.extend(
        FILES_CHECKS
            .iter()
            .map(|row| (row.0, "files", reversible, BOTH, row.1, findings)),
    );
    let ids = |profile: &str| -> Vec<String> {
        let checks = library.profile(profile).unwrap();
        checks.iter().map(|c| c.id().to_string()).collect()
    };
    let mut expected: Vec<&str> = rows.iter().map(|r| r.0).collect();
    expected.extend(SSHD_CHECKS.iter().map(|row| row.0));
    expected.extend(SERVICE_CHECKS.iter().map(|row| row.0));
    expected.extend(ACCOUNT_CHECKS.iter().map(|row| row.0));
    expected.extend(PAM_CHECKS.iter().map(|row| row.0));
    expected.extend(LOGGING_CHECKS.iter().map(|row| row.0));
    expected.sort_unstable();
    assert_eq!(ids("strict"), expected);
    assert_eq!(expected.len(), 189);
    let strict_only = |id: &str| {
        rows.iter().any(|r| r.0 == id && r.3 == STRICT)
            || SSHD_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || SERVICE_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || ACCOUNT_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || PAM_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || LOGGING_CHECKS.iter().any(|row| row.0 == id && !row.2)
    };
    expected.retain(|id| !strict_only(id));
    assert_eq!(ids("baseline"), expected);
    assert_eq!(expected.len(), 143);
    for (id, area, class, profiles, exposure, retest) in rows {
        let check = get(&library, id);
        assert_eq!(check.area(), area, "{id}");
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.profiles(), profiles, "{id}");
        let distributions = match id {
            "boot-os-supported" => &["debian *", "ubuntu *"][..],
            // The order that draft::render writes.
            "package-below-fixed" => &["debian 12", "debian 13", "ubuntu 22.04", "ubuntu 24.04"],
            _ => &RELEASES,
        };
        assert_eq!(check.distributions(), distributions, "{id}");
        assert_eq!(check.names_exact_releases(), id != "boot-os-supported");
        assert_eq!(check.exposure(), exposure, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), retest, "{id}");
        let setting = SUDO_SETTINGS.iter().find(|(c, _)| *c == id).map(|e| e.1);
        assert_eq!(check.setting(), setting, "{id}");
    }
}

/// The checks of `sudo` with the step `sudo_default_set`, each with its setting.
const SUDO_SETTINGS: [(&str, &str); 3] = [
    ("sudo-logfile", "logfile"),
    ("sudo-timestamp-timeout", "timestamp_timeout-15"),
    ("sudo-use-pty", "use_pty"),
];

/// The reversible checks of `cron`. The helper performs none of their steps yet.
const CRON_FIXES: [&str; 9] = [
    "at-files-perms",
    "cron-active",
    "cron-allow-perms",
    "cron-crontab-perms",
    "cron-d-perms",
    "cron-daily-perms",
    "cron-hourly-perms",
    "cron-monthly-perms",
    "cron-weekly-perms",
];

/// Asserts the state and the item keys of a built-in check that makes one read, on each
/// release.
fn assert_state(id: &str, value: &str, state: State, keys: &[&str]) {
    let check = get(&built_in(), id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    for distribution in check.distributions() {
        let (got, reason, items) = state_of(&check, distribution, &[(reads[0].clone(), value)]);
        assert_eq!((got, reason), (state, None), "{id} {value:?}");
        assert_eq!(items, keys, "{id} {value:?}");
    }
}

#[test]
fn cron_file_checks() {
    // The path id, whether it is a folder, the widest mode, a mode that is over it and whether the
    // group must be root.
    for (id, path, folder, widest, over, root_group) in [
        (
            "cron-allow-perms",
            "cron_allow",
            false,
            "0640",
            "0644",
            false,
        ),
        ("cron-crontab-perms", "crontab", false, "0600", "0601", true),
        ("cron-d-perms", "cron_d", true, "0700", "0750", true),
        ("cron-daily-perms", "cron_daily", true, "0700", "0750", true),
        (
            "cron-hourly-perms",
            "cron_hourly",
            true,
            "0700",
            "0750",
            true,
        ),
        (
            "cron-monthly-perms",
            "cron_monthly",
            true,
            "0700",
            "0750",
            true,
        ),
        (
            "cron-weekly-perms",
            "cron_weekly",
            true,
            "0700",
            "0750",
            true,
        ),
    ] {
        assert_eq!(
            get(&built_in(), id).needed_reads(),
            [key(Fact::FileMeta, &[path])],
            "{id}"
        );
        let kind = if folder { "directory" } else { "file" };
        let clean = |meta: &str| assert_state(id, meta, State::Clean, &[]);
        // The item has the path id as its key, and a value that two reads find is one item.
        let finding = |meta: &str| assert_state(id, meta, State::Finding, &[path]);
        clean("absent");
        for mode in [widest, "0400", "0000"] {
            clean(&format!("{kind} {mode} root root"));
        }
        for mode in [over, "0755", "0666", "1700", "4600", "0002"] {
            finding(&format!("{kind} {mode} root root"));
        }
        // What is behind a link is not read, so a link is a finding whatever it points to.
        finding("link 0777 root root");
        finding(&format!("{kind} {widest} daemon root"));
        finding(&format!("{kind} {over} daemon crontab"));
        let group = format!("{kind} {widest} root crontab");
        if root_group {
            finding(&group);
        } else {
            clean(&group);
        }
    }
}

#[test]
fn at_files_check() {
    let id = "at-files-perms";
    let (allow, deny) = ("/etc/at.allow", "/etc/at.deny");
    assert_state(id, "absent", State::Clean, &[]);
    // The check does not judge the group. at-allow-exists does, for at.allow.
    for group in ["daemon", "root"] {
        let value = format!("{allow} file 0640 root {group}\n{deny} file 0600 root {group}");
        assert_state(id, &value, State::Clean, &[]);
    }
    for (value, keys) in [
        (format!("{deny} file 0644 root daemon"), &[deny][..]),
        (format!("{deny} file 1640 root daemon"), &[deny]),
        (format!("{deny} file 0640 daemon daemon"), &[deny]),
        (
            format!("{allow} file 0640 root daemon\n{deny} file 0666 root daemon"),
            &[deny],
        ),
        (format!("{allow} link 0777 root root"), &[allow]),
        // The items of the mode come before those of the owner.
        (
            format!("{allow} file 0640 daemon daemon\n{deny} file 0666 root daemon"),
            &[deny, allow],
        ),
    ] {
        assert_state(id, &value, State::Finding, keys);
    }
    // Only the complete lines of a value that was cut count.
    let check = get(&built_in(), id);
    let run = |value: String| {
        let reads = [(key(Fact::GlobMeta, &["at_files"]), partial(&value))];
        evaluate(&check, Some("debian 13"), &reads, &[])
    };
    let e = run(format!("{allow} file 0666 root daemon\n{deny} file 06"));
    assert_eq!(e.state, State::Finding);
    assert_eq!(
        e.items,
        [item(allow, &[allow, "file", "0666", "root", "daemon"])]
    );
    let e = run(format!("{allow} file 0640 root daemon\n{deny} file 0666"));
    assert_eq!(e.state, State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("output_limit"));
}

#[test]
fn cron_active_check() {
    let id = "cron-active";
    assert_state(id, "enabled active", State::Clean, &[]);
    // A server without cron runs no job late.
    assert_state(id, "not-found", State::Clean, &[]);
    // With the value of a masked unit: on Ubuntu 22.04, a removal of cron without a purge masks it.
    for value in [
        "masked inactive",
        "enabled inactive",
        "disabled active",
        "disabled inactive",
        "enabled failed",
    ] {
        assert_state(id, value, State::Finding, &["cron.service"]);
    }
}

#[test]
fn allow_list_checks() {
    let id = "cron-allow-exists";
    assert_state(id, "absent", State::Finding, &["cron_allow"]);
    // The check reads only whether the file is there.
    assert_state(id, "file 0666 root root", State::Clean, &[]);

    let check = get(&built_in(), "at-allow-exists");
    let list = key(Fact::FileMeta, &["at_allow"]);
    let package = key(Fact::PackageVersion, &["at"]);
    let files = key(Fact::GlobMeta, &["at_files"]);
    assert_eq!(
        check.needed_reads(),
        [list.clone(), package.clone(), files.clone()]
    );
    let run = |file: ReadOutcome, version: ReadOutcome, both: ReadOutcome| {
        let reads = [
            (list.clone(), file),
            (package.clone(), version),
            (files.clone(), both),
        ];
        evaluate(&check, Some("ubuntu 24.04"), &reads, &[])
    };
    let present = "file 0640 root daemon";
    let (installed, missing) = ("3.2.5-2.1ubuntu3", "not-installed");
    let deny = "/etc/at.deny file 0640 root daemon";
    let allow = "/etc/at.allow file 0640 root daemon";
    let both = format!("{allow}\n{deny}");
    let e = run(complete("absent"), complete(installed), complete(deny));
    assert_eq!(e.state, State::Finding);
    assert_eq!(
        e.items,
        [
            item("at_allow", &["absent"]),
            item("at", &[installed]),
            item("at_files", &[deny])
        ]
    );
    for (file, version, files) in [
        // With neither file, only root can schedule a job.
        ("absent", installed, "absent"),
        ("absent", missing, deny),
        ("absent", missing, "absent"),
        (present, installed, &both),
        (present, installed, allow),
        (present, missing, &both),
        (present, missing, allow),
    ] {
        let e = run(complete(file), complete(version), complete(files));
        assert_eq!(e.state, State::Clean, "{file} {version} {files}");
    }
    // at ignores a list that the group daemon cannot read, and follows at.deny. A link is not read.
    for file in [
        "file 0640 root root",
        "file 0600 root daemon",
        "file 0400 root daemon",
        "file 0000 root daemon",
        "link 0777 root root",
    ] {
        let both = format!("/etc/at.allow {file}\n{deny}");
        let e = run(complete(file), complete(installed), complete(&both));
        assert_eq!(e.state, State::Finding, "{file}");
        assert_eq!(e.items[0].key, "at_allow", "{file}");
        let e = run(complete(file), complete(missing), complete(&both));
        assert_eq!(e.state, State::Clean, "{file}");
    }
    for mode in ["0640", "0440", "0240", "0040"] {
        let file = format!("file {mode} root daemon");
        let both = format!("/etc/at.allow {file}\n{deny}");
        let e = run(complete(&file), complete(installed), complete(&both));
        assert_eq!(e.state, State::Clean, "{file}");
    }
    let read_failed = || failed("read_failed");
    for e in [
        run(read_failed(), complete(installed), complete(deny)),
        run(complete("absent"), read_failed(), complete(deny)),
        run(complete("absent"), complete(installed), read_failed()),
    ] {
        assert_eq!(e.state, State::CheckFailed);
        assert_eq!(e.reason.as_deref(), Some("read_failed"));
    }
    // A value that was cut does not prove that a file is there.
    let e = run(complete("absent"), complete(installed), partial(&both));
    assert_eq!(e.state, State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("output_limit"));
}

/// The advice for each folder clears the setgid bit, which is a finding too. `chmod` with four digits
/// keeps that bit on a folder.
#[test]
fn the_advice_for_each_cron_folder_clears_the_special_bits() {
    let library = built_in();
    for name in [
        "cron.d",
        "cron.daily",
        "cron.hourly",
        "cron.monthly",
        "cron.weekly",
    ] {
        let id = format!("{}-perms", name.replace('.', "-"));
        let command = format!("chmod 00700 /etc/{name}.");
        assert!(get(&library, &id).advice().contains(&command), "{id}");
    }
}

/// The fixes of `cron` are steps that the helper does not perform yet, so no finding gets a plan.
#[test]
fn the_cron_checks_give_no_plan() {
    let library = built_in();
    for id in CRON_FIXES {
        let check = get(&library, id);
        assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
    }
    assert_eq!(get(&library, "cron-active").unit(), Some("cron"));
    for id in ["at-allow-exists", "cron-allow-exists"] {
        assert_eq!(get(&library, id).no_plan(), Some(NoPlan::HumanOnly), "{id}");
    }
}

/// A failed read of a file is never clean.
#[test]
fn a_cron_check_whose_read_fails_is_check_failed() {
    let library = built_in();
    for id in CRON_FIXES {
        let check = get(&library, id);
        let reads = [(check.needed_reads()[0].clone(), failed("read_failed"))];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!(e.state, State::CheckFailed, "{id}");
        assert_eq!(e.reason.as_deref(), Some("read_failed"), "{id}");
    }
}

/// The state and the item keys of a built-in check that reads one fact without an argument.
fn state_of_value(id: &str, fact: Fact, value: &str) -> (State, Vec<String>) {
    let check = get(&built_in(), id);
    assert_eq!(check.needed_reads(), [key(fact, &[])], "{id}");
    let (state, reason, items) = state_of(&check, "debian 13", &[(key(fact, &[]), value)]);
    assert_eq!(reason, None, "{id} {value:?}");
    (state, items)
}

#[test]
fn firewall_input_checks() {
    // Each value, and the checks that find it. The key of the item is the manager.
    let ids = [
        "firewall-default-drop",
        "firewall-loopback-only-local",
        "firewall-one-manager",
        "firewall-ufw-rate-limit",
    ];
    let cases: [(&str, &[&str]); 8] = [
        ("none accept no no", &ids[..2]),
        ("nftables drop yes no", &[]),
        ("ufw drop yes yes", &[]),
        ("ufw drop no no", &[ids[1], ids[3]]),
        ("firewalld accept no no", &ids[..2]),
        // A second manager beside ufw, such as a table of firewall_restrict_port, does not close
        // the finding of the rate limit.
        ("mixed drop no no", &ids[1..]),
        ("mixed drop yes no", &ids[2..]),
        ("mixed accept no yes", &ids[..3]),
    ];
    for (value, finds) in cases {
        for id in ids {
            let want = if finds.contains(&id) {
                let manager = value.split(' ').next().unwrap();
                (State::Finding, vec![manager.to_string()])
            } else {
                (State::Clean, vec![])
            };
            assert_eq!(
                state_of_value(id, Fact::FirewallInput, value),
                want,
                "{id} {value}"
            );
        }
    }
}

#[test]
fn listening_ports_checks() {
    let open =
        |value: &str| state_of_value("firewall-open-ports-ruled", Fact::ListeningPorts, value);
    let unexpected =
        |value: &str| state_of_value("firewall-unexpected-listener", Fact::ListeningPorts, value);
    let clean = (State::Clean, vec![]);
    let finding = |keys: &[&str]| {
        let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        (State::Finding, keys)
    };
    assert_eq!(open("none"), clean);
    assert_eq!(open("tcp 8081 non-local a.service yes"), clean);
    assert_eq!(open("tcp 8081 local a.service no"), clean);
    assert_eq!(
        open("tcp 8081 non-local a.service no\nudp 5355 non-local systemd-resolved.service no"),
        finding(&["tcp/8081", "udp/5355"])
    );

    assert_eq!(unexpected("none"), clean);
    for unit in checks::tables::EXPECTED_LISTENERS {
        for protocol in ["tcp", "udp"] {
            let value = format!("{protocol} 1000 non-local {unit} no");
            assert_eq!(unexpected(&value), clean, "{value}");
        }
    }
    // The ports of a DHCP client count for no unit, and only for UDP.
    for port in ["68", "546"] {
        for unit in ["ifup@eth0.service", "-"] {
            let value = format!("udp {port} non-local {unit} no");
            assert_eq!(unexpected(&value), clean, "{value}");
            let value = format!("tcp {port} non-local {unit} no");
            assert_eq!(unexpected(&value), finding(&[&format!("tcp/{port}")]));
        }
    }
    assert_eq!(unexpected("tcp 9999 local a.service yes"), clean);
    // A rule for the port does not make the service expected, and an unknown unit is a finding.
    assert_eq!(
        unexpected(
            "tcp 22 non-local ssh.service no\ntcp 9999 non-local - yes\nudp 53 non-local a.service yes"
        ),
        finding(&["tcp/9999", "udp/53"])
    );
}

/// The state and the item keys of a built-in check that reads the files of one id.
fn state_of_files(id: &str, fact: Fact, argument: &str, value: &str) -> (State, Vec<String>) {
    let check = get(&built_in(), id);
    let read = key(fact, &[argument]);
    // The comparisons of the mode and the owner share one read.
    assert_eq!(check.needed_reads(), std::slice::from_ref(&read), "{id}");
    // The helper does not perform the steps of these checks yet.
    assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
    let (state, reason, items) = state_of(&check, "debian 13", &[(read, value)]);
    assert_eq!(reason, None, "{id} {value:?}");
    (state, items)
}

#[test]
fn the_configuration_file_of_the_ssh_server() {
    let state =
        |value: &str| state_of_files("ssh-config-perms", Fact::FileMeta, "sshd_config", value);
    for value in ["file 0600 root root", "file 0400 root root", "absent"] {
        assert_eq!(state(value), (State::Clean, vec![]), "{value}");
    }
    // The item has the path id as its key, and a file that is wrong in every field is one item.
    for value in [
        "file 0644 root root",
        "file 0640 root root",
        "file 0700 root root",
        "file 4600 root root",
        "file 0600 admin root",
        "file 0600 root admin",
        "link 0777 root root",
        "file 0666 admin admin",
    ] {
        let want = (State::Finding, vec!["sshd_config".to_string()]);
        assert_eq!(state(value), want, "{value}");
    }
}

#[test]
fn the_other_files_of_the_ssh_server() {
    // The most open mode that is clean, and one bit more.
    for (id, glob, clean, open) in [
        ("ssh-dropin-perms", "sshd_dropins", "0600", "0640"),
        (
            "ssh-host-private-keys",
            "ssh_host_private_keys",
            "0600",
            "0604",
        ),
        (
            "ssh-host-public-keys",
            "ssh_host_public_keys",
            "0644",
            "0664",
        ),
    ] {
        let state = |value: &str| state_of_files(id, Fact::GlobMeta, glob, value);
        // sshd always has a host key, so no key at the default path is a finding.
        let absent = if id == "ssh-host-private-keys" {
            (State::Finding, vec![glob.to_string()])
        } else {
            (State::Clean, vec![])
        };
        assert_eq!(state("absent"), absent, "{id}");
        for mode in [clean, "0400"] {
            // The catalogue gives these checks no group.
            let value = format!("/a file {mode} root root\n/b file {mode} root other");
            assert_eq!(state(&value), (State::Clean, vec![]), "{id} {mode}");
        }
        // Only the bad file is an item, with its path as the key.
        for bad in [
            format!("file {open} root root"),
            format!("file {clean} admin root"),
            "link 0777 root root".to_string(),
            format!("file {open} admin root"),
        ] {
            let value = format!("/a file {clean} root root\n/b\\040c {bad}");
            let want = (State::Finding, vec!["/b\\040c".to_string()]);
            assert_eq!(state(&value), want, "{id} {bad}");
        }
        let two = format!("/a file {open} root root\n/b file {clean} admin root");
        // The items of the mode come before those of the owner.
        let want = (State::Finding, vec!["/a".to_string(), "/b".to_string()]);
        assert_eq!(state(&two), want, "{id}");
    }
}

/// The items that a person can name for a check of files or of the client: the path id of
/// `file_meta`, a path of `glob_meta`, and the file id with its key of `config_value`.
#[test]
fn the_items_of_the_file_and_client_checks() {
    let library = built_in();
    let config = get(&library, "ssh-config-perms");
    let dropins = get(&library, "ssh-dropin-perms");
    let keys = get(&library, "ssh-host-private-keys");
    let ciphers = get(&library, "ssh-client-ciphers-fips");
    for (check, item, can) in [
        (&config, Some("sshd_config"), true),
        (&config, Some("file"), false),
        (&config, Some("/etc/ssh/sshd_config"), false),
        (&config, None, false),
        (&dropins, Some("/etc/ssh/sshd_config.d/a.conf"), true),
        (&dropins, Some("a.conf"), false),
        (&dropins, None, false),
        (&keys, Some("/etc/ssh/ssh_host_ed25519_key"), true),
        // The item of a server with no key at the default path.
        (&keys, Some("ssh_host_private_keys"), true),
        (&ciphers, Some("ssh_client Ciphers"), true),
        (&ciphers, Some("ssh_client"), false),
        (&ciphers, Some("Ciphers"), false),
    ] {
        assert_eq!(check.can_have_item(item), can, "{} {item:?}", check.id());
    }
}

#[test]
fn the_lists_of_the_ssh_client() {
    let library = built_in();
    for (id, name, list) in [
        (
            "ssh-client-ciphers-fips",
            "Ciphers",
            "aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com",
        ),
        (
            "ssh-client-macs-fips",
            "MACs",
            "hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com",
        ),
    ] {
        let check = get(&library, id);
        let read = key(Fact::ConfigValue, &["ssh_client", name]);
        assert_eq!(check.needed_reads(), std::slice::from_ref(&read), "{id}");
        assert_eq!(check.no_plan(), Some(NoPlan::HumanOnly), "{id}");
        let state = |value: &str| state_of(&check, "ubuntu 24.04", &[(read.clone(), value)]);
        assert_eq!(state(list), (State::Clean, None, vec![]), "{id}");
        let finding = (State::Finding, None, vec![format!("ssh_client {name}")]);
        let longer = format!("{list},other");
        for value in ["unset", "none", &longer, &format!("default,-{list}")] {
            assert_eq!(state(value), finding, "{id} {value}");
        }
    }
}

#[test]
fn seawall_tables_check() {
    let state =
        |value: &str| state_of_value("firewall-seawall-tables-loaded", Fact::SeawallTables, value);
    assert_eq!(state("none"), (State::Clean, vec![]));
    assert_eq!(state("seawall-default loaded"), (State::Clean, vec![]));
    assert_eq!(
        state("seawall-default loaded\nseawall-p1 missing"),
        (State::Finding, vec!["seawall-p1".to_string()])
    );
}

/// The items of sockets: the key names the protocol and the port, also for a partial value, and two
/// units on one port stay two items with one key.
#[test]
fn socket_items() {
    let check = get(&built_in(), "firewall-open-ports-ruled");
    let run = |outcome: ReadOutcome| {
        let reads = [(key(Fact::ListeningPorts, &[]), outcome)];
        evaluate(&check, Some("debian 13"), &reads, &[])
    };
    let one = "tcp 8081 non-local a.service no\ntcp 8081 non-local b.service no";
    let items = [
        item("tcp/8081", &["tcp", "8081", "non-local", "a.service", "no"]),
        item("tcp/8081", &["tcp", "8081", "non-local", "b.service", "no"]),
    ];
    let e = run(complete(one));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, items);
    // The last line of a partial value can be cut, so it proves nothing.
    let e = run(partial(&format!("{one}\nudp 5355 non-lo")));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, items);

    // An exception for one port covers both units on it, and no other port.
    let accepted = |keys: &[&str], covered: &[&str]| {
        let mut covers = Covers::default();
        covers.insert(check.id(), cover(false, covered));
        let line = line(check.id(), library::State::Finding, None, keys, None);
        counts_as_accepted(&line, &BTreeMap::new(), &covers)
    };
    assert!(accepted(&["tcp/8081", "tcp/8081"], &["tcp/8081"]));
    assert!(!accepted(&["tcp/8081", "udp/5355"], &["tcp/8081"]));
}

#[test]
fn the_sshd_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, setting, keywords) in SSHD_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "ssh", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        let profiles: &[&str] = if baseline {
            &["baseline", "strict"]
        } else {
            &["strict"]
        };
        assert_eq!(check.profiles(), profiles, "{id}");
        assert_eq!(check.distributions(), RELEASES, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        assert_eq!(check.setting(), setting, "{id}");
        let reads: Vec<ReadKey> = if keywords.is_empty() {
            vec![key(Fact::SshdMatchKeywords, &[])]
        } else {
            keywords
                .iter()
                .map(|k| key(Fact::SshdOption, &[k]))
                .collect()
        };
        assert_eq!(check.needed_reads(), reads, "{id}");
        // No sshd check becomes a plan: a person makes the change.
        let (class, refusal) = match setting {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert!(!check.step_is_performed(), "{id}");
        assert_eq!(
            check.plan(
                &item(reads[0].words.first().map_or("x", |w| w), &["x"]),
                &PlanInputs::default()
            ),
            Err(refusal),
            "{id}"
        );
    }
}

/// The key of a read that is written as its fact and its argument.
fn read_of(words: &str) -> ReadKey {
    let mut words = words.split(' ');
    let fact = Fact::from_name(words.next().unwrap()).unwrap();
    ReadKey {
        fact,
        words: words.map(str::to_string).collect(),
    }
}

#[test]
fn the_service_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, unit, reads) in SERVICE_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "services", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        let profiles: &[&str] = if baseline {
            &["baseline", "strict"]
        } else {
            &["strict"]
        };
        assert_eq!(check.profiles(), profiles, "{id}");
        assert_eq!(check.distributions(), RELEASES, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        assert_eq!(check.unit(), unit, "{id}");
        assert_eq!(check.setting(), None, "{id}");
        let keys: Vec<ReadKey> = reads.iter().map(|r| read_of(r)).collect();
        assert_eq!(check.needed_reads(), keys, "{id}");
        // No check of the area becomes a plan: a person makes the change.
        let (class, refusal) = match unit {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert!(!check.step_is_performed(), "{id}");
        let found = item(keys[0].words.first().map_or("x", |w| w), &["x"]);
        assert_eq!(
            check.plan(&found, &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// Each unit of each reversible check is a finding alone: when it is active, and when its unit file
/// state is `enabled`. A stopped unit in the state `generated` or `indirect` is clean, although it
/// can start at boot. The other units of the check are not installed.
#[test]
fn each_service_that_is_active_or_enabled_is_a_finding() {
    let library = built_in();
    for (id, _, _, unit, _) in SERVICE_CHECKS {
        if unit.is_none() || unit == Some("ctrl-alt-del") {
            continue;
        }
        let check = get(&library, id);
        for own in check.needed_reads() {
            let state = |value: &str| {
                let values: Vec<(ReadKey, &str)> = check
                    .needed_reads()
                    .into_iter()
                    .map(|k| {
                        if k == own {
                            (k, value)
                        } else {
                            (k, "not-found")
                        }
                    })
                    .collect();
                state_of(&check, "debian 13", &values)
            };
            let name = own.words.join(" ");
            for value in [
                "enabled active",
                "enabled inactive",
                "disabled active",
                "generated active",
                "indirect active",
            ] {
                // One item, also when both the running and the boot state are a finding.
                assert_eq!(
                    state(value),
                    (State::Finding, None, vec![name.clone()]),
                    "{id} {name} {value}"
                );
            }
            for value in [
                "disabled inactive",
                "masked inactive",
                "generated inactive",
                "indirect inactive",
                "not-found",
            ] {
                assert_eq!(state(value).0, State::Clean, "{id} {name} {value}");
            }
        }
    }
}

/// The three findings of ufw need one set of commands, in an order that never closes SSH: the rules
/// that allow SSH come before the steps that close every other port.
#[test]
fn the_ufw_advices_give_one_set_of_commands_that_keeps_ssh_open() {
    let library = built_in();
    let commands = |id: &str| {
        let advice = get(&library, id).advice().to_string();
        let start = advice.find("ufw prepend allow").expect(id);
        let last = "ufw enable";
        let end = advice.find(last).expect(id) + last.len();
        advice[start..end].to_string()
    };
    let set = commands("firewall-default-drop");
    assert_eq!(commands("firewall-loopback-only-local"), set);
    assert_eq!(commands("firewall-ufw-rate-limit"), set);
    let order = [
        "ufw prepend allow from <address of the Seawall machine> to any port <SSH port> proto tcp",
        "ufw limit <SSH port>/tcp (not if rules open SSH to chosen networks only)",
        // A second rule for a port that a rule names would open it to every address.
        "ufw allow <port>/<tcp or udp> for each port clients need and no rule names",
        "ufw prepend deny from 127.0.0.0/8",
        "ufw prepend deny from ::1",
        "ufw default deny incoming",
        "ufw enable",
    ];
    assert_eq!(set, order.join(", "));
    assert!(!set.contains("<port>/tcp"), "{set}");
    // A server can have SSH on another port, so no command names a port of its own.
    assert!(!set.contains("22"), "{set}");
}

/// A restart loads a reversed rule again when the reverse could not remove the table file. So the
/// advice allows it on both signs of a fix that is still wanted, and names the reverse for the rest.
#[test]
fn the_advice_of_a_missing_table_restarts_only_a_fix_that_was_not_reversed() {
    let advice = get(&built_in(), "firewall-seawall-tables-loaded")
        .advice()
        .to_string();
    let order = [
        "Only if ",
        "action apply and state applied",
        ", and the server has no ",
        "/reverse-failed",
        "systemctl restart seawall-firewall.service",
        "In every other case",
        "seawall fix reverse <plan id> again.",
    ];
    let mut rest = advice.as_str();
    for part in order {
        let at = rest
            .find(part)
            .unwrap_or_else(|| panic!("{part}: {advice}"));
        rest = &rest[at + part.len()..];
    }
    assert_eq!(rest, "", "{advice}");
}

/// The command of each advice works on the units that the check finds. `systemctl mask` fails on a
/// unit file in `/etc/systemd/system`, where the telnet socket is, because no package ships it.
#[test]
fn the_advice_of_each_service_gives_a_command_that_works() {
    let library = built_in();
    for (id, _, _, unit, _) in SERVICE_CHECKS {
        if unit.is_none() {
            continue;
        }
        let check = get(&library, id);
        let advice = check.advice();
        let telnet = id == "service-telnet-server-off";
        assert_eq!(
            advice.contains("systemctl mask "),
            !telnet,
            "{id}: {advice}"
        );
        assert_eq!(
            advice.contains("systemctl disable --now inetutils-telnetd.socket"),
            telnet,
            "{id}: {advice}"
        );
    }
    // The package inetutils-inetd gives its unit the alias inetd.service, and a mask of an alias
    // fails while its link exists.
    let check = get(&library, "service-inetd-off");
    let advice = check.advice();
    assert!(advice.contains("use inetutils-inetd.service"), "{advice}");
    // update-exim4.conf reads its file as shell, where a bare semicolon ends the assignment.
    let check = get(&library, "service-mta-local-only");
    let advice = check.advice();
    assert!(
        advice.contains("dc_local_interfaces='127.0.0.1 ; ::1'"),
        "{advice}"
    );
    // A masked target leaves the reboot that systemd forces after more than 7 presses.
    let check = get(&library, "service-ctrl-alt-del-off");
    let advice = check.advice();
    assert!(advice.contains("CtrlAltDelBurstAction=none"), "{advice}");
    // On Ubuntu 24.04, a restart of a service that waits for its next start keeps the count, so
    // the reset comes first.
    let check = get(&library, "service-restart-loop");
    let advice = check.advice();
    let reset = advice.find("systemctl reset-failed");
    let restart = advice.find("systemctl restart");
    assert!(reset.is_some() && reset < restart, "{advice}");
}

#[test]
fn the_edge_values_of_the_other_service_checks() {
    let library = built_in();
    let cases: [(&str, &str, &[&str], &[&str]); 5] = [
        (
            "service-ssh-active",
            "unit ssh.service",
            &["enabled active", "disabled active"],
            &["enabled inactive", "enabled failed", "not-found"],
        ),
        (
            "service-ctrl-alt-del-off",
            "unit ctrl-alt-del.target",
            &["masked inactive"],
            &["disabled inactive", "enabled inactive", "not-found"],
        ),
        (
            "service-mta-local-only",
            "listening_ports",
            &[
                "none",
                "tcp 25 local postfix.service no",
                "tcp 2525 non-local postfix.service no",
                "tcp 22 non-local ssh.service no\ntcp 25 local postfix.service no",
                "tcp 465 local postfix.service no\ntcp 587 local postfix.service no",
            ],
            &[
                "tcp 25 non-local postfix.service no",
                "tcp 25 local postfix.service no\ntcp 25 non-local - no",
                "tcp 25 local postfix.service no\ntcp 465 non-local postfix.service no",
                "tcp 25 local postfix.service no\ntcp 587 non-local postfix.service no",
            ],
        ),
        (
            "service-failed-units",
            "active_units",
            &["a.service simple active running 0"],
            &["a.service simple failed failed 0"],
        ),
        (
            "service-restart-loop",
            "active_units",
            &[
                "a.service simple active running 0",
                "a.service simple active running 5",
                "getty@tty1.service idle active running 6",
                "serial-getty@ttyS0.service idle active running 40",
            ],
            &[
                "a.service simple active running 6",
                "a.service simple activating auto-restart 6\ngetty@tty1.service idle active running 6",
            ],
        ),
    ];
    for (id, read, clean, finding) in cases {
        let check = get(&library, id);
        let state = |value: &str| state_of(&check, "debian 13", &[(read_of(read), value)]).0;
        for value in clean {
            assert_eq!(state(value), State::Clean, "{id} {value}");
        }
        for value in finding {
            assert_eq!(state(value), State::Finding, "{id} {value}");
        }
    }
    // Each package alone is a finding.
    for (id, _, _, _, reads) in SERVICE_CHECKS {
        if !id.starts_with("package-") {
            continue;
        }
        let check = get(&library, id);
        for own in reads {
            let values = |value: &'static str| -> Vec<(ReadKey, &str)> {
                reads
                    .iter()
                    .map(|r| (read_of(r), if r == own { value } else { "not-installed" }))
                    .collect()
            };
            assert_eq!(
                state_of(&check, "debian 13", &values("1.0-1")),
                (State::Finding, None, read_of(own).words),
                "{id} {own}"
            );
            assert_eq!(
                state_of(&check, "debian 13", &values("not-installed")).0,
                State::Clean,
                "{id} {own}"
            );
        }
    }
}

/// The rows of checks-library/accounts.toml by id, for the parts that the library API does not give.
fn accounts_file() -> BTreeMap<String, toml::Table> {
    let text = fs::read_to_string(repo().join("checks-library/accounts.toml")).unwrap();
    let area: toml::Table = toml::from_str(&text).unwrap();
    let rows = area["check"].as_array().unwrap().iter();
    rows.map(|row| row.as_table().unwrap().clone())
        .map(|row| (row["id"].as_str().unwrap().to_string(), row))
        .collect()
}

#[test]
fn the_account_checks_match_their_table() {
    let library = built_in();
    let rows = accounts_file();
    for (id, exposure, baseline, fix, read) in ACCOUNT_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "accounts", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        let profiles: &[&str] = if baseline {
            &["baseline", "strict"]
        } else {
            &["strict"]
        };
        assert_eq!(check.profiles(), profiles, "{id}");
        assert_eq!(check.distributions(), RELEASES, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        let reads: Vec<String> = check
            .needed_reads()
            .iter()
            .map(|k| {
                [&[k.fact.name().to_string()], &k.words[..]]
                    .concat()
                    .join(" ")
            })
            .collect();
        assert_eq!(reads.join(", "), read, "{id}");
        // No check becomes a plan: a person makes the change.
        let (class, refusal) = match fix {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        let step = rows[id].get("fix").and_then(|f| f["step"].as_str());
        assert_eq!(step, fix.map(|f| f.0.name()), "{id}");
        assert_eq!(check.setting(), fix.and_then(|f| f.1), "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        assert_eq!(
            check.plan(&item("root", &["root"]), &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

#[test]
fn the_logging_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, fix, reads) in LOGGING_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "logging", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        let profiles: &[&str] = if baseline {
            &["baseline", "strict"]
        } else {
            &["strict"]
        };
        assert_eq!(check.profiles(), profiles, "{id}");
        assert_eq!(check.distributions(), RELEASES, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        let needed: Vec<String> = check
            .needed_reads()
            .iter()
            .map(|k| format!("{} {}", k.fact.name(), k.words.join(" ")))
            .collect();
        assert_eq!(needed, reads, "{id}");
        // The helper performs no step of the area, so a finding gives the advice and no plan.
        let (class, setting, unit, refusal) = match fix {
            LoggingFix::Setting(s) => (Class::Reversible, Some(s), None, NoPlan::NotYetAvailable),
            LoggingFix::Unit(u) => (Class::Reversible, None, Some(u), NoPlan::NotYetAvailable),
            LoggingFix::Advice => (Class::HumanOnly, None, None, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.setting(), setting, "{id}");
        assert_eq!(check.unit(), unit, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        let words = check.needed_reads()[0].words.join(" ");
        assert_eq!(
            check.plan(&item(&words, &["x"]), &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// The state of a `logging` check on a distribution with these values of its reads, in read order.
fn logging_state(id: &str, distribution: &str, values: &[&str]) -> State {
    let check = get(&built_in(), id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), values.len(), "{id}");
    let values: Vec<(ReadKey, &str)> = reads.into_iter().zip(values.iter().copied()).collect();
    let (state, reason, _) = state_of(&check, distribution, &values);
    assert_eq!(reason, None, "{id} {values:?}");
    state
}

#[test]
fn the_edge_values_of_the_logging_checks() {
    // The check, the values that are clean and the values that are a finding.
    type Case = (
        &'static str,
        &'static [&'static [&'static str]],
        &'static [&'static [&'static str]],
    );
    let cases: [Case; 10] = [
        (
            "logging-journal-remote-off",
            &[&["not-found"], &["disabled inactive"], &["masked inactive"]],
            &[
                &["enabled active"],
                &["disabled active"],
                &["enabled inactive"],
            ],
        ),
        (
            "logging-rsyslog-no-listen",
            &[&["unset", "unset"]],
            &[
                &["present", "unset"],
                &["unset", "present"],
                &["present", "present"],
            ],
        ),
        // Without a running rsyslog, nothing is missing.
        (
            "logging-forward-to-syslog",
            &[
                &["yes", "enabled active"],
                &["no", "enabled inactive"],
                &["no", "not-found"],
                &["unset", "not-found"],
                &["unset", "disabled inactive"],
            ],
            &[&["no", "enabled active"], &["no", "disabled active"]],
        ),
        (
            "logging-journald-active",
            &[&["static active"]],
            &[&["static inactive"], &["static failed"], &["not-found"]],
        ),
        (
            "logging-journald-persistent",
            &[&["persistent"], &["auto"], &["unset"]],
            &[&["volatile"], &["none"]],
        ),
        (
            "logging-remote-host",
            &[
                &["present", "unset"],
                &["unset", "https://log.example"],
                &["present", "https://log.example"],
            ],
            &[&["unset", "unset"]],
        ),
        (
            "logging-rsyslog-active",
            &[&["not-found"], &["enabled active"], &["static active"]],
            &[
                &["disabled active"],
                &["disabled inactive"],
                &["enabled inactive"],
                &["enabled failed"],
                &["masked inactive"],
                &["masked active"],
            ],
        ),
        (
            "logging-rsyslog-file-mode",
            &[&["0640"], &["0600"], &["unset"]],
            &[&["0644"], &["0660"], &["0641"]],
        ),
        (
            "logging-journald-compress",
            &[&["yes"], &["512"], &["unset"]],
            &[&["no"]],
        ),
        (
            "logging-logrotate-present",
            &[&["enabled active"], &["disabled active"]],
            &[
                &["enabled inactive"],
                &["disabled inactive"],
                &["not-found"],
            ],
        ),
    ];
    for (id, clean, finding) in cases {
        for distribution in RELEASES {
            for values in clean {
                let state = logging_state(id, distribution, values);
                assert_eq!(state, State::Clean, "{id} {distribution} {values:?}");
            }
            for values in finding {
                let state = logging_state(id, distribution, values);
                assert_eq!(state, State::Finding, "{id} {distribution} {values:?}");
            }
        }
    }
}

/// Without the key, journald uses the default that it was built with: no on Debian 13 and Ubuntu
/// 24.04, and yes on Debian 12 and Ubuntu 22.04.
#[test]
fn an_unset_forward_to_syslog_is_a_finding_where_journald_does_not_forward() {
    for (distribution, expected) in [
        ("debian 13", State::Finding),
        ("ubuntu 24.04", State::Finding),
        ("debian 12", State::Clean),
        ("ubuntu 22.04", State::Clean),
    ] {
        let values = ["unset", "enabled active"];
        let state = logging_state("logging-forward-to-syslog", distribution, &values);
        assert_eq!(state, expected, "{distribution}");
    }
}

/// The states of the account checks on the files of the pinned image of each distribution, with the
/// two accounts of helper/install.md and the default account of cloud-init, are those of
/// checks-library/expected.
#[test]
fn the_account_checks_on_the_files_of_each_image() {
    let library = built_in();
    for name in RELEASES {
        let distribution = name.replace(' ', "-");
        let raw = |file: &str| {
            let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/range");
            fs::read_to_string(folder.join(format!("cat-{file}.clean.{distribution}"))).unwrap()
        };
        // cloud-init makes the default account of the image with useradd and locks its password.
        let user = name.split(' ').next().unwrap();
        let passwd = format!(
            "{}{user}:x:1000:1000::/home/{user}:/bin/bash\n",
            raw("passwd")
        );
        let shadow = format!("{}{user}:!:20809:0:99999:7:::\n", raw("shadow"));
        let accounts = passwd_shadow::passwd(&passwd).unwrap();
        let groups = passwd_shadow::group(&format!("{}{user}:x:1000:\n", raw("group"))).unwrap();
        let login_defs = raw("login-defs");
        // The mode that useradd gives a home folder: HOME_MODE, or without it 0777 less UMASK.
        let octal = |key: &str| {
            login_defs
                .lines()
                .filter_map(|line| line.strip_prefix(key))
                .find_map(|value| u32::from_str_radix(value.trim(), 8).ok())
        };
        let user_mode = octal("HOME_MODE").unwrap_or_else(|| 0o777 & !octal("UMASK").unwrap());
        let folder = |mode, uid, gid| FileMeta {
            kind: "directory",
            mode,
            uid,
            gid,
        };
        // The homes of root and of the two accounts of helper/install.md are private. Every other
        // home but that of the default account is a folder of root, and /nonexistent is absent.
        let home = |path: &str| -> Result<Option<FileMeta>, ()> {
            Ok(match path {
                "/nonexistent" => None,
                "/root" => Some(folder(0o700, 0, 0)),
                _ if path == format!("/home/{user}") => Some(folder(user_mode, 1000, 1000)),
                _ => Some(match path.strip_prefix("/var/lib/seawall-") {
                    Some(_) => {
                        let line = passwd.lines().find(|l| l.contains(path)).unwrap();
                        let field = |i| line.split(':').nth(i).unwrap().parse().unwrap();
                        folder(0o700, field(2), field(3))
                    }
                    None => folder(0o755, 0, 0),
                }),
            })
        };
        let accounts_value = passwd_shadow::accounts_value(
            &accounts,
            &passwd_shadow::AccountContext {
                shadow: &passwd_shadow::shadow(&shadow).unwrap(),
                groups: &groups,
                uid_min: shell_settings::uid_min(&login_defs).unwrap(),
                today: 20_900,
            },
            home,
        )
        .unwrap();
        for account in ["seawall-read", "seawall-write", user] {
            assert!(
                accounts_value.contains(&format!("\n{account} ")),
                "{name}: {account}"
            );
        }
        let root_path = shell_settings::root_path_value(
            &shell_settings::root_folders(&login_defs, &raw("etc-environment")).unwrap(),
            // Only the image of Ubuntu 22.04 has /snap/bin, and / belongs to root.
            |path| {
                let present = path != "/snap/bin" || name == "ubuntu 22.04";
                Ok(present.then(|| folder(0o755, 0, 0)))
            },
            |_| Ok::<_, ()>(folder(0o755, 0, 0)),
            |uid| passwd_shadow::owner_name(&accounts, uid),
            |gid| passwd_shadow::group_name(&groups, gid),
        )
        .unwrap();
        // The fixture has a line "==> <path> <==" before each file.
        let profile_d = raw("profile-d")
            .split("==> /etc/profile.d/")
            .skip(1)
            .map(|part| part.split_once(" <==\n").unwrap())
            .filter(|(file, _)| file.ends_with(".sh"))
            .map(|(file, text)| (file.to_string(), text.to_string()))
            .collect();
        let files = shell_settings::LoginFiles {
            profile: raw("etc-profile"),
            bash_bashrc: raw("etc-bash-bashrc"),
            profile_d,
            root_profile: raw("root-profile"),
            root_bashrc: raw("root-bashrc"),
        };
        let config_value = |id: &str, key: &str| {
            let texts = config::Texts {
                main: Some(match id {
                    "login_defs" => login_defs.clone(),
                    "useradd_defaults" => raw("useradd-defaults"),
                    _ => panic!("{id}"),
                }),
                drop_ins: vec![],
            };
            let file = protocol::tables::config_file(id).unwrap();
            config::value(file, key, &texts, &mut |_| panic!("an include")).unwrap()
        };
        let value = |key: &ReadKey| match key.fact {
            Fact::Accounts => accounts_value.clone(),
            Fact::Groups => passwd_shadow::groups_value(&groups).unwrap(),
            Fact::Shells => shell_settings::shells(&raw("etc-shells")),
            Fact::RootPath => root_path.clone(),
            Fact::ShellSettings => shell_settings::shell_settings(&files),
            Fact::ConfigValue => config_value(&key.words[0], &key.words[1]),
            fact => panic!("{fact:?}"),
        };
        let expected =
            fs::read_to_string(repo().join(format!("checks-library/expected/{distribution}.toml")))
                .unwrap();
        let expected: toml::Table = toml::from_str(&expected).unwrap();
        for (id, ..) in ACCOUNT_CHECKS {
            let check = get(&library, id);
            let values: Vec<(ReadKey, String)> = check
                .needed_reads()
                .into_iter()
                .map(|read| {
                    let value = value(&read);
                    assert!(read.fact.can_print(&value), "{id}: {value}");
                    (read, value)
                })
                .collect();
            let values: Vec<(ReadKey, &str)> = values
                .iter()
                .map(|(read, value)| (read.clone(), value.as_str()))
                .collect();
            let (state, reason, items) = state_of(&check, name, &values);
            assert_eq!(reason, None, "{name} {id}");
            assert_eq!(
                Some(state.as_str()),
                expected["expected"][id].as_str(),
                "{name} {id}: {items:?}"
            );
        }
    }
}

/// The accounts that accounts-system-no-shell leaves out are those that `account_nologin` never
/// changes, by their whole name.
#[test]
fn the_exceptions_of_the_system_accounts() {
    let check = &accounts_file()["accounts-system-no-shell"];
    let line = &check["read"][0]["finding_when"]["any_line"];
    let names: Vec<&str> = line["1"]["not_in"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert_eq!(names, protocol::tables::NEVER_NOLOGIN);

    let line =
        |name: &str| format!("{name} 990 990 /bin/sh locked -1 -1 -1 -1 -1 no yes 0700 yes yes");
    let state = |value: &str| state_of_value("accounts-system-no-shell", Fact::Accounts, value);
    for name in names {
        assert_eq!(state(&line(name)), (State::Clean, vec![]), "{name}");
    }
    assert_eq!(
        state(&format!(
            "{}\n{}",
            line("seawall-read"),
            line("seawall-read2")
        )),
        (State::Finding, vec!["seawall-read2".to_string()])
    );
}

/// The spellings of a shell that is no login shell: `/sbin` and `/bin` are links on both
/// distributions, so an account can name either path.
const NO_LOGIN_SHELLS: [&str; 6] = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/usr/bin/nologin",
    "/bin/nologin",
    "/usr/bin/false",
    "/bin/false",
];

#[test]
fn every_spelling_of_no_login_shell() {
    // Each list of shells in the file is the same one.
    let rows = accounts_file();
    let mut lists = 0;
    for (id, row) in &rows {
        for read in row["read"].as_array().unwrap() {
            let shell = read["finding_when"]
                .get("any_line")
                .filter(|_| read["fact"].as_str() == Some("accounts"))
                .and_then(|line| line.get("4"));
            let Some(shell) = shell else { continue };
            let list = shell.get("in").or(shell.get("not_in")).unwrap();
            let list: Vec<&str> = list
                .as_array()
                .unwrap()
                .iter()
                .map(|shell| shell.as_str().unwrap())
                .collect();
            assert_eq!(list, NO_LOGIN_SHELLS, "{id}");
            lists += 1;
        }
    }
    assert_eq!(lists, 6);

    let finding = |name: &str| (State::Finding, vec![name.to_string()]);
    let clean = (State::Clean, vec![]);
    for shell in NO_LOGIN_SHELLS
        .into_iter()
        .chain(["/bin/sh", "/opt/nologin"])
    {
        let login = !NO_LOGIN_SHELLS.contains(&shell);
        // A system account with a password, whose home folder has the given mode and owner.
        let state = |id: &str, home: &str| {
            let line = format!("svc 990 990 {shell} set 1 365 7 30 -1 no yes {home}");
            state_of_value(id, Fact::Accounts, &line)
        };
        for (id, home) in [
            ("accounts-home-exists", "absent yes -"),
            ("accounts-home-exists", "unreadable yes -"),
            ("accounts-home-owner-mode", "0700 yes no"),
            ("accounts-home-owner-mode", "0777 yes yes"),
            ("accounts-home-owner-mode", "unreadable yes -"),
            ("accounts-system-no-shell", "0700 yes yes"),
        ] {
            let want = if login { finding("svc") } else { clean.clone() };
            assert_eq!(state(id, home), want, "{id} {shell} {home}");
        }
        let want = if login { clean.clone() } else { finding("svc") };
        let id = "accounts-invalid-shell-locked";
        assert_eq!(state(id, "0700 yes yes"), want, "{id} {shell}");
        let want = if shell.ends_with("nologin") && !login {
            finding(shell)
        } else {
            clean.clone()
        };
        let value = format!("/bin/bash\n{shell}");
        let id = "accounts-nologin-not-in-shells";
        assert_eq!(state_of_value(id, Fact::Shells, &value), want, "{shell}");
    }
    let id = "accounts-nologin-not-in-shells";
    assert_eq!(state_of_value(id, Fact::Shells, "none"), clean);
}

#[test]
fn members_and_primary_users_of_the_shadow_group() {
    let check = get(&built_in(), "accounts-shadow-group-empty");
    let ann = |uid: u32, gid: u32| {
        format!("ann {uid} {gid} /bin/bash set 1 365 7 30 -1 no yes 0700 no yes")
    };
    for (members, account, want) in [
        ("-", ann(1000, 1000), &[][..]),
        // The user id 42 is not the group.
        ("-", ann(42, 1000), &[]),
        ("-", ann(1000, 42), &["ann"]),
        ("ann", ann(1000, 1000), &["shadow"]),
        ("bob", ann(1000, 42), &["shadow", "ann"]),
    ] {
        let groups = format!("root 0 -\nshadow 42 {members}");
        let (state, reason, items) = state_of(
            &check,
            "debian 13",
            &[
                (key(Fact::Groups, &[]), &groups),
                (key(Fact::Accounts, &[]), &account),
            ],
        );
        let finding = if want.is_empty() {
            State::Clean
        } else {
            State::Finding
        };
        assert_eq!((state, reason), (finding, None), "{members} {account}");
        assert_eq!(items, want, "{members} {account}");
    }
}

/// An absent folder has the mode and the owner of the folder where a user can make it.
#[test]
fn an_absent_folder_of_the_root_path() {
    for (parent, state) in [
        ("0755 root root", State::Clean),
        ("0700 root staff", State::Clean),
        ("1777 root root", State::Finding),
        ("0775 root staff", State::Finding),
        ("0755 ann ann", State::Finding),
    ] {
        let value = format!("/usr/bin directory 0755 root root\n/gone/bin absent {parent}");
        let items = if state == State::Finding {
            vec!["/gone/bin".to_string()]
        } else {
            vec![]
        };
        assert_eq!(
            state_of_value("accounts-root-path", Fact::RootPath, &value),
            (state, items),
            "{parent}"
        );
    }
}

#[test]
fn the_edge_values_of_the_account_checks() {
    // root counts as each account with a password does.
    let root = "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0700 yes yes";
    for id in [
        "accounts-existing-inactive",
        "accounts-existing-max-age",
        "accounts-existing-min-age",
    ] {
        assert_eq!(
            state_of_value(id, Fact::Accounts, root),
            (State::Finding, vec!["root".to_string()]),
            "{id}"
        );
        let locked = root.replace(" set ", " locked ");
        assert_eq!(
            state_of_value(id, Fact::Accounts, &locked).0,
            State::Clean,
            "{id}"
        );
    }
    let settings = |root: &str, tmout: &str| {
        format!("umask_system unset -\numask_root {root} -\ntmout {tmout}")
    };
    for (root, tmout, umask_state, tmout_state) in [
        (
            "unset",
            "unset not-readonly",
            State::Finding,
            State::Finding,
        ),
        ("027", "900 readonly", State::Clean, State::Clean),
        ("077", "901 readonly", State::Clean, State::Finding),
        ("022", "900 not-readonly", State::Finding, State::Finding),
    ] {
        let value = settings(root, tmout);
        for (id, state) in [
            ("accounts-root-umask", umask_state),
            ("accounts-shell-timeout", tmout_state),
        ] {
            assert_eq!(
                state_of_value(id, Fact::ShellSettings, &value).0,
                state,
                "{id} {value}"
            );
        }
    }
    let library = built_in();
    for (id, clean, finding) in [
        (
            "accounts-pass-max-days",
            &["365", "1"][..],
            &["-1", "366", "unset"][..],
        ),
        ("accounts-pass-min-days", &["1", "7"], &["0", "-1", "unset"]),
        (
            "accounts-pass-warn-age",
            &["7", "14"],
            &["6", "-1", "unset"],
        ),
        ("accounts-inactive", &["45", "0"], &["-1", "46", "unset"]),
        (
            "accounts-umask-login-defs",
            &["027", "077"],
            &["022", "unset"],
        ),
        (
            "accounts-encrypt-method",
            &["YESCRYPT", "SHA512"],
            &["MD5", "SHA256", "unset"],
        ),
    ] {
        let check = get(&library, id);
        let read = check.needed_reads().remove(0);
        for (values, want) in [(clean, State::Clean), (finding, State::Finding)] {
            for value in values {
                assert_eq!(
                    state_of(&check, "debian 13", &[(read.clone(), value)]),
                    (
                        want,
                        None,
                        if want == State::Finding {
                            vec![read.words.join(" ")]
                        } else {
                            vec![]
                        }
                    ),
                    "{id} {value}"
                );
            }
        }
    }
}

/// The state of an `sshd_option` check whose one keyword has this value.
fn sshd_state(library: &Library, id: &str, value: &str) -> State {
    let check = get(library, id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    state_of(&check, "debian 13", &[(reads[0].clone(), value)]).0
}

#[test]
fn the_edge_values_of_the_sshd_checks() {
    let library = built_in();
    for (id, clean, finding) in [
        (
            "ssh-login-grace-time",
            &["1", "60"][..],
            &["0", "61", "120"][..],
        ),
        ("ssh-max-auth-tries", &["1", "4"], &["5", "6"]),
        ("ssh-client-alive-interval", &["1", "600"], &["0", "601"]),
        ("ssh-client-alive-count", &["1"], &["0", "2", "3"]),
        ("ssh-max-sessions", &["0", "10"], &["11"]),
        ("ssh-max-startups", &["10:30:60"], &["10:30:100", "5:30:60"]),
        (
            "ssh-root-login-off",
            &["no"],
            &["yes", "without-password", "forced-commands-only"],
        ),
        (
            "ssh-log-level",
            &["INFO", "VERBOSE"],
            &["SILENT", "ERROR", "DEBUG1"],
        ),
        ("ssh-banner", &["/etc/issue.net", "/etc/issue"], &["none"]),
        (
            "ssh-tcp-forwarding-off",
            &["no"],
            &["yes", "local", "remote"],
        ),
        ("ssh-ignore-rhosts", &["yes"], &["no", "shosts-only"]),
    ] {
        for value in clean {
            assert_eq!(
                sshd_state(&library, id, value),
                State::Clean,
                "{id} {value}"
            );
        }
        for value in finding {
            assert_eq!(
                sshd_state(&library, id, value),
                State::Finding,
                "{id} {value}"
            );
        }
    }
    // A keyword that the server does not have is a finding, but for GSSAPI, which a server built
    // without it cannot offer.
    for (id, _, _, _, keywords) in SSHD_CHECKS {
        let expected = if keywords.is_empty() || id == "ssh-gssapi-off" {
            State::Clean
        } else {
            State::Finding
        };
        let check = get(&library, id);
        let unset = if keywords.is_empty() { "none" } else { "unset" };
        let values: Vec<(ReadKey, &str)> = check
            .needed_reads()
            .into_iter()
            .map(|k| (k, unset))
            .collect();
        assert_eq!(state_of(&check, "debian 13", &values).0, expected, "{id}");
    }
}

#[test]
fn each_weak_algorithm_alone_is_a_finding() {
    let library = built_in();
    let weak: [(&str, &str, &[&str]); 3] = [
        (
            "ssh-ciphers-no-weak",
            "aes256-ctr",
            &[
                "3des-cbc",
                "aes128-cbc",
                "aes192-cbc",
                "aes256-cbc",
                "rijndael-cbc@lysator.liu.se",
            ],
        ),
        (
            "ssh-kex-no-weak",
            "ecdh-sha2-nistp256",
            &[
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1",
            ],
        ),
        (
            "ssh-macs-no-weak",
            "hmac-sha2-256",
            &[
                "hmac-md5",
                "hmac-md5-96",
                "hmac-ripemd160",
                "hmac-sha1",
                "hmac-sha1-96",
                "umac-64@openssh.com",
                "hmac-md5-etm@openssh.com",
                "hmac-md5-96-etm@openssh.com",
                "hmac-ripemd160-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha1-96-etm@openssh.com",
                "umac-64-etm@openssh.com",
            ],
        ),
    ];
    for (id, good, names) in weak {
        assert_eq!(sshd_state(&library, id, good), State::Clean, "{id}");
        for name in names {
            for value in [name.to_string(), format!("{good},{name}")] {
                assert_eq!(sshd_state(&library, id, &value), State::Finding, "{value}");
            }
        }
    }
    // The approved list in another order is a finding: the check compares the whole value.
    for (id, list) in [
        (
            "ssh-ciphers-fips",
            "aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com",
        ),
        (
            "ssh-kex-fips",
            "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256",
        ),
        (
            "ssh-macs-fips",
            "hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com",
        ),
    ] {
        assert_eq!(sshd_state(&library, id, list), State::Clean, "{id}");
        let mut names: Vec<&str> = list.split(',').collect();
        names.reverse();
        assert_eq!(
            sshd_state(&library, id, &names.join(",")),
            State::Finding,
            "{id}"
        );
    }
}

#[test]
fn one_list_of_users_or_groups_limits_the_access() {
    let library = built_in();
    let check = get(&library, "ssh-access-limited");
    for set in check.needed_reads() {
        let values: Vec<(ReadKey, &str)> = check
            .needed_reads()
            .into_iter()
            .map(|k| {
                if k == set {
                    (k, "admins")
                } else {
                    (k, "unset")
                }
            })
            .collect();
        assert_eq!(
            state_of(&check, "debian 13", &values).0,
            State::Clean,
            "{set:?}"
        );
    }
}

/// `ssh-match-overrides` names each keyword that another check of the area reads, and the two
/// keywords of `ssh_password_login`, so a later check cannot be forgotten.
#[test]
fn a_match_block_that_sets_a_checked_keyword_is_a_finding() {
    let library = built_in();
    let mut keywords: BTreeSet<String> = library
        .profile("strict")
        .unwrap()
        .iter()
        .filter(|c| c.area() == "ssh")
        .flat_map(|c| c.needed_reads())
        .filter(|k| k.fact == Fact::SshdOption)
        .flat_map(|k| k.words)
        .collect();
    keywords.extend(["passwordauthentication", "kbdinteractiveauthentication"].map(String::from));
    let text = fs::read_to_string(repo().join("checks-library/ssh.toml")).unwrap();
    let area: toml::Table = toml::from_str(&text).unwrap();
    let check = area["check"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"].as_str() == Some("ssh-match-overrides"))
        .unwrap();
    let listed: Vec<String> = check["read"][0]["finding_when"]["any_line"]["1"]["in"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_string())
        .collect();
    assert_eq!(listed, keywords.into_iter().collect::<Vec<_>>());

    let check = get(&library, "ssh-match-overrides");
    let read = key(Fact::SshdMatchKeywords, &[]);
    let state = |value: &str| state_of(&check, "debian 13", &[(read.clone(), value)]);
    assert_eq!(
        state("forcecommand\npermitrootlogin\nx11forwarding"),
        (
            State::Finding,
            None,
            vec!["permitrootlogin".to_string(), "x11forwarding".to_string()]
        )
    );
    assert_eq!(state("chrootdirectory\nforcecommand").0, State::Clean);
}

/// The state and the item keys of a check of `files`, whose reads all use the one value.
fn files_state(
    library: &Library,
    id: &str,
    distribution: &str,
    value: &str,
) -> (State, Vec<String>) {
    let check = get(library, id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    let (state, reason, items) = state_of(&check, distribution, &[(reads[0].clone(), value)]);
    assert_eq!(reason, None, "{id} {value:?}");
    (state, items)
}

/// Each limit of each check of `files`: a value at the limits is clean, and one bit of the mode,
/// another owner or another group beyond them is a finding.
#[test]
fn the_files_checks_match_their_table() {
    let library = built_in();
    for (id, _, argument, path, kind, mode, owner_read, groups) in FILES_CHECKS {
        let (fact, item, start) = match path {
            None => (Fact::FileMeta, argument, String::new()),
            Some(path) => (Fact::GlobMeta, path, format!("{path} ")),
        };
        let check = get(&library, id);
        assert_eq!(check.needed_reads(), [key(fact, &[argument])], "{id}");
        assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
        assert_eq!(
            check.plan(&self::item(item, &[]), &PlanInputs::default()),
            Err(NoPlan::NotYetAvailable),
            "{id}"
        );
        for distribution in RELEASES {
            let owner = files_owner(id, distribution);
            let group = groups.first().copied().unwrap_or("daemon");
            let expect = |mode: u32, owner: &str, group: &str, finding: bool| {
                let value = format!("{start}{kind} {mode:04o} {owner} {group}");
                let expected = if finding {
                    (State::Finding, vec![item.to_string()])
                } else {
                    (State::Clean, vec![])
                };
                let state = files_state(&library, id, distribution, &value);
                assert_eq!(state, expected, "{id} {distribution} {value}");
            };
            expect(mode, owner, group, false);
            expect(0, owner, group, false);
            for bit in (0..12).map(|n| 1 << n).filter(|bit| mode & bit == 0) {
                expect(mode | bit, owner, group, true);
            }
            expect(mode, "daemon", group, owner_read);
            for group in groups {
                expect(mode, owner, group, false);
            }
            expect(mode, owner, "users", !groups.is_empty());
            // A line that is wrong in every field is one item.
            expect(0o7777, "daemon", "users", true);
            let state = files_state(&library, id, distribution, "absent");
            assert_eq!(state, (State::Clean, vec![]), "{id}");
        }
    }
    for distribution in RELEASES {
        let state = |value| files_state(&library, "files-hosts-equiv", distribution, value);
        assert_eq!(state("absent"), (State::Clean, vec![]));
        for value in ["file 0600 root root", "link 0777 root root"] {
            let finding = (State::Finding, vec!["hosts_equiv".to_string()]);
            assert_eq!(state(value), finding, "{value}");
        }
    }
}

/// A link always has the mode 0777. Only the paths that are links on each release are left
/// out, and only while they are links.
#[test]
fn links_in_the_files_checks() {
    let library = built_in();
    for (id, value, items) in [
        (
            "files-bin-dirs",
            "/bin link 0777 root root\n/sbin link 0777 root root",
            &[][..],
        ),
        (
            "files-bin-dirs",
            "/usr/local/bin link 0777 root root",
            &["/usr/local/bin"],
        ),
        (
            "files-bin-dirs",
            "/bin directory 0777 root root\n/sbin link 0777 root root",
            &["/bin"],
        ),
        ("files-bin-dirs", "/bin link 0777 daemon root", &["/bin"]),
        (
            "files-lib-dirs",
            "/lib link 0777 root root\n/lib64 link 0777 root root",
            &[],
        ),
        (
            "files-lib-dirs",
            "/usr/local/lib link 0777 root root",
            &["/usr/local/lib"],
        ),
        (
            "files-lib-dirs",
            "/lib directory 0777 root root\n/lib64 link 0777 root root",
            &["/lib"],
        ),
        ("files-passwd", "link 0777 root root", &["passwd"]),
        // A linked key is not read, and its owner is.
        (
            "files-tls-private-keys",
            "/etc/ssl/private/a.key link 0777 root root",
            &[],
        ),
        (
            "files-tls-private-keys",
            "/etc/ssl/private/a.key link 0777 daemon root",
            &["/etc/ssl/private/a.key"],
        ),
        (
            "files-tls-private-keys",
            "/etc/ssl/private directory 0710 root root",
            &[],
        ),
        (
            "files-tls-private-keys",
            "/etc/ssl/private directory 0711 root root",
            &["/etc/ssl/private"],
        ),
        // The folder behind a link is not read, so the folder as a link is a finding.
        (
            "files-tls-private-keys",
            "/etc/ssl/private link 0777 root root\n/etc/ssl/private/a.key file 0640 root ssl-cert",
            &["/etc/ssl/private"],
        ),
        // Two files that are wrong are two items.
        (
            "files-tls-private-keys",
            "/etc/ssl/private/a.key file 0644 root root\n/etc/ssl/private/b.key file 0600 root root\n/etc/ssl/private/c.key file 0600 daemon root",
            &["/etc/ssl/private/a.key", "/etc/ssl/private/c.key"],
        ),
    ] {
        let state = if items.is_empty() {
            State::Clean
        } else {
            State::Finding
        };
        for distribution in RELEASES {
            let mut found = files_state(&library, id, distribution, value);
            found.1.sort_unstable();
            assert_eq!(found.0, state, "{id} {value:?}");
            assert_eq!(found.1, items, "{id} {value:?}");
        }
    }
}

/// `/var/log/btmp` keeps failed logins, so its widest mode is narrower than that of the other login
/// records.
#[test]
fn the_failed_logins_have_a_mode_of_their_own() {
    let library = built_in();
    for distribution in RELEASES {
        for (path, mode, finding) in [
            ("/var/log/btmp", "0600", false),
            ("/var/log/btmp", "0660", false),
            ("/var/log/btmp", "0644", true),
            ("/var/log/btmp", "0664", true),
            ("/var/log/btmp", "0661", true),
            ("/var/log/btmp", "0666", true),
            ("/var/log/wtmp", "0664", false),
            ("/var/log/lastlog", "0664", false),
            ("/run/utmp", "0664", false),
            ("/run/utmp", "0666", true),
        ] {
            let value = format!("{path} file {mode} root utmp");
            let expected = if finding {
                (State::Finding, vec![path.to_string()])
            } else {
                (State::Clean, vec![])
            };
            let state = files_state(&library, "files-wtmp-btmp", distribution, &value);
            assert_eq!(state, expected, "{value}");
        }
    }
}

/// The service systemd-journal-remote owns `/var/log/journal/remote` and the files in it. Its user
/// and group are accepted there, and the modes still count.
#[test]
fn the_journals_of_other_servers_belong_to_their_service() {
    let library = built_in();
    let (dirs, files) = ("files-journal-dirs", "files-journal-files");
    let service = "systemd-journal-remote";
    for (id, path, meta, finding) in [
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0755 {service} {service}"),
            false,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 2755 {service} systemd-journal"),
            false,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            "directory 2755 root systemd-journal".into(),
            false,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0775 {service} {service}"),
            true,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0755 daemon {service}"),
            true,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0755 {service} users"),
            true,
        ),
        // Another folder of the journal does not belong to the service.
        (
            dirs,
            "/var/log/journal/a",
            format!("directory 0755 {service} systemd-journal"),
            true,
        ),
        (
            dirs,
            "/var/log/journal/a",
            format!("directory 0755 root {service}"),
            true,
        ),
        (
            dirs,
            "/run/log/journal/remote",
            format!("directory 0755 {service} {service}"),
            true,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 {service} {service}"),
            false,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 {service} systemd-journal"),
            false,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0644 {service} {service}"),
            true,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 daemon {service}"),
            true,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 {service} users"),
            true,
        ),
        // The group of the service counts only on a file that the service owns.
        (
            files,
            "/var/log/journal/a/system.journal",
            format!("file 0640 root {service}"),
            true,
        ),
    ] {
        let value = format!("{path} {meta}");
        let expected = if finding {
            (State::Finding, vec![path.to_string()])
        } else {
            (State::Clean, vec![])
        };
        for distribution in RELEASES {
            let state = files_state(&library, id, distribution, &value);
            assert_eq!(state, expected, "{value}");
        }
    }
}

/// The advice for a folder clears the setgid bit, which is a finding too. `chmod` with four digits
/// keeps that bit on a folder.
#[test]
fn the_advice_for_a_folder_clears_the_special_bits() {
    let library = built_in();
    for (id, commands) in [
        ("files-bin-dirs", &["chmod u-s,g-s,o-t,go-w "][..]),
        ("files-lib-dirs", &["chmod u-s,g-s,o-t,go-w "]),
        ("files-tls-private-keys", &["chmod 00710 "]),
        ("files-journal-dirs", &["chmod 02755 "]),
        ("files-var-log-dir", &["chmod 00775 ", "chmod 00755 "]),
    ] {
        let check = get(&library, id);
        for command in commands {
            assert!(check.advice().contains(command), "{id} {command}");
        }
    }
}

/// A cut list of files proves a finding on its whole lines, and is never clean.
#[test]
fn a_cut_list_of_files_is_never_clean() {
    let library = built_in();
    let check = get(&library, "files-bin-dirs");
    let run = |value: &str| {
        let read = (key(Fact::GlobMeta, &["bin_dirs"]), partial(value));
        evaluate(&check, Some("debian 13"), &[read], &[])
    };
    let clean = "/usr/bin directory 0755 root root";
    let bad = "/usr/local/bin directory 0757 root root";
    let e = run(&format!("{clean}\n{bad}\n/usr/sb"));
    assert_eq!(e.state, library::State::Finding);
    let keys: Vec<&str> = e.items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(keys, ["/usr/local/bin"]);
    // The last line can be cut, so it proves nothing.
    for value in [format!("{clean}\n{bad}"), format!("{clean}\n{clean}")] {
        let e = run(&value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
        assert!(e.items.is_empty());
    }
}

/// An item of `file_meta` is the argument of the read, and one of `glob_meta` a path.
#[test]
fn items_of_the_files_checks() {
    let library = built_in();
    for (id, fits, refused) in [
        (
            "files-passwd",
            "passwd",
            ["/etc/passwd", "shadow", "file", "root", "file_meta", ""],
        ),
        (
            "files-hosts-equiv",
            "hosts_equiv",
            [
                "/etc/hosts.equiv",
                "passwd",
                "file",
                "root",
                "file_meta",
                "",
            ],
        ),
        (
            "files-bin-dirs",
            "/usr/local/bin",
            ["bin_dirs", "bin", "link", "root", "glob_meta", ""],
        ),
    ] {
        let check = get(&library, id);
        assert!(check.can_have_item(Some(fits)), "{id}");
        for key in refused {
            assert!(!check.can_have_item(Some(key)), "{id} {key:?}");
        }
        assert!(!check.can_have_item(None), "{id}");
    }
}

#[test]
fn reads_match_the_range() {
    let library = built_in();
    let words = |id: &str| -> Vec<(Fact, Vec<String>)> {
        get(&library, id)
            .needed_reads()
            .into_iter()
            .map(|k| (k.fact, k.words))
            .collect()
    };
    assert_eq!(
        words("ssh-password-login"),
        [(Fact::SshPasswordLogin, vec![])]
    );
    let accounts = words("default-account-unlocked");
    assert!(accounts.iter().all(|(f, _)| *f == Fact::AccountState));
    let names: Vec<String> = accounts.into_iter().map(|(_, w)| w.join(" ")).collect();
    assert_eq!(names, ACCOUNTS);
    assert!(names.iter().any(|a| a == "guest"));
    assert_eq!(
        words("management-port-public"),
        [(Fact::Listening, vec!["8080".to_string()])]
    );
    assert_eq!(
        words("package-below-fixed"),
        [(Fact::PackageVersion, vec!["libde265-0".to_string()])]
    );
}

#[test]
fn package_matches_each_image() {
    let library = built_in();
    let package = get(&library, "package-below-fixed");
    let text = fs::read_to_string(repo().join("range/machines.toml")).unwrap();
    let machines: toml::Table = toml::from_str(&text).unwrap();
    // The value of os_release on the machines of each image of range/machines.toml.
    let distribution = BTreeMap::from([
        ("debian", "debian 13"),
        ("ubuntu", "ubuntu 24.04"),
        ("debian12", "debian 12"),
        ("ubuntu2204", "ubuntu 22.04"),
    ]);
    let images = machines["image"].as_table().unwrap();
    assert_eq!(images.len(), distribution.len());
    for (image, values) in images {
        let value = |key: &str| values[key].as_str().unwrap();
        let name = value("planted_package");
        let key = ReadKey {
            fact: Fact::PackageVersion,
            words: vec![name.to_string()],
        };
        assert_eq!(
            package.needed_reads(),
            std::slice::from_ref(&key),
            "{image}"
        );
        let d = distribution[image.as_str()];
        let state = |installed| state_of(&package, d, &[(key.clone(), installed)]);
        assert_eq!(
            state(value("planted_version")),
            (State::Finding, None, vec![name.to_string()]),
            "{image}"
        );
        assert_eq!(state(value("fixed_version")).0, State::Clean, "{image}");
        assert_eq!(state("not-installed").0, State::Clean, "{image}");
        assert!(
            package.advice().contains(value("fixed_version")),
            "{image}: the advice names the fixed version"
        );
    }
    // Another distribution writes no line.
    let key = ReadKey {
        fact: Fact::PackageVersion,
        words: vec!["libde265-0".to_string()],
    };
    assert_eq!(
        state_of(&package, "ubuntu 26.04", &[(key, "1.0.0")]).0,
        State::Skipped
    );
}

/// The state of a check of `pam` on a target where its required check is clean. A setting that
/// `values` does not name is `unset`, and a stack has no rule.
fn pam_state(library: &Library, id: &str, values: &[(&str, &str)]) -> (State, Option<String>) {
    let check = get(library, id);
    let reads: Vec<(ReadKey, ReadOutcome)> = check
        .needed_reads()
        .into_iter()
        .map(|k| {
            let words = k.words.join(" ");
            let value = values.iter().find(|(w, _)| *w == words);
            let default = match k.fact {
                Fact::PamStack => "none",
                _ => "unset",
            };
            (k, complete(value.map_or(default, |v| v.1)))
        })
        .collect();
    let named = |w: &str| check.needed_reads().iter().any(|k| k.words.join(" ") == w);
    assert!(values.iter().all(|(w, _)| named(w)), "{id}: {values:?}");
    let clean = check.requires().iter();
    let clean: Vec<(&str, RequirementState)> = clean
        .map(|r| (r.as_str(), RequirementState::Clean))
        .collect();
    let e = evaluate(&check, Some("debian 13"), &reads, &clean);
    (e.state, e.reason)
}

#[test]
fn the_pam_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, setting) in PAM_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "pam", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        assert_eq!(check.profiles().len(), 1 + usize::from(baseline), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        assert_eq!(check.setting(), setting, "{id}");
        // Only a person makes the change: the helper does not perform config_set yet.
        let (class, refusal) = match setting {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        // A setting has no effect without its module.
        let required = match setting.and_then(|s| s.split_once(' ')) {
            Some(("faillock", _)) => &["pam-faillock-present"][..],
            Some(("pwquality", _)) => &["pam-pwquality-present"],
            _ => &[],
        };
        assert_eq!(check.requires(), required, "{id}");
        for name in required {
            let finding = RequirementState::NotClean {
                state: State::Finding,
                reason: None,
            };
            let reads: Vec<_> = check
                .needed_reads()
                .into_iter()
                .map(|k| (k, complete("0")))
                .collect();
            let e = evaluate(&check, Some("debian 13"), &reads, &[(name, finding)]);
            assert_eq!(e.state, State::NotChecked, "{id}");
            assert_eq!(e.reason.as_deref(), Some("requirement_not_met"), "{id}");
            assert_eq!(e.requirement.as_deref(), Some(*name), "{id}");
        }
    }
}

/// The settings of the modules at the bounds of their checks.
#[test]
fn the_edge_values_of_the_pam_settings() {
    let library = built_in();
    for (id, read, clean, finding) in [
        (
            "pam-faillock-audit",
            "faillock audit",
            &["present"][..],
            &["unset"][..],
        ),
        (
            "pam-faillock-deny",
            "faillock deny",
            // Without a number, the module locks after 3 failed logins.
            &["1", "5", "unset"],
            &["0", "6"],
        ),
        (
            "pam-faillock-interval",
            "faillock fail_interval",
            &["900", "unset"],
            &["0", "899"],
        ),
        (
            "pam-faillock-root",
            "faillock even_deny_root",
            &["present"],
            &["unset"],
        ),
        // 0 never unlocks the account.
        (
            "pam-faillock-unlock-time",
            "faillock unlock_time",
            &["0", "900"],
            &["1", "899", "unset"],
        ),
        (
            "pam-pwquality-dictcheck",
            "pwquality dictcheck",
            &["1", "unset"],
            &["0"],
        ),
        (
            "pam-pwquality-difok",
            "pwquality difok",
            &["8"],
            &["7", "unset"],
        ),
        (
            "pam-pwquality-enforcing",
            "pwquality enforcing",
            &["1", "unset"],
            &["0"],
        ),
        (
            "pam-pwquality-maxrepeat",
            "pwquality maxrepeat",
            &["1", "3"],
            &["0", "4", "unset"],
        ),
        (
            "pam-pwquality-maxsequence",
            "pwquality maxsequence",
            &["1", "3"],
            &["0", "4", "unset"],
        ),
        (
            "pam-pwquality-minlen",
            "pwquality minlen",
            &["14"],
            &["13", "unset"],
        ),
        (
            "pam-pwquality-root",
            "pwquality enforce_for_root",
            &["present"],
            &["unset"],
        ),
    ] {
        for (values, state) in [(clean, State::Clean), (finding, State::Finding)] {
            for value in values {
                let got = pam_state(&library, id, &[(read, value)]);
                assert_eq!(got, (state, None), "{id} {value}");
            }
        }
    }
    // Four classes, or one credit of -1 for each class.
    let classes = |minclass: &str, credits: [&str; 4]| {
        let values = [
            ("pwquality minclass", minclass),
            ("pwquality dcredit", credits[0]),
            ("pwquality ucredit", credits[1]),
            ("pwquality lcredit", credits[2]),
            ("pwquality ocredit", credits[3]),
        ];
        pam_state(&library, "pam-pwquality-classes", &values).0
    };
    assert_eq!(classes("4", ["unset"; 4]), State::Clean);
    for minclass in ["3", "unset"] {
        assert_eq!(classes(minclass, ["-1"; 4]), State::Clean);
        assert_eq!(classes(minclass, ["-2", "-1", "-1", "-1"]), State::Clean);
        for other in ["0", "1", "unset"] {
            assert_eq!(classes(minclass, ["-1", "-1", "-1", other]), State::Finding);
        }
    }
}

/// The rules of the login stack: the stock stacks of the four releases, a stack that is not there,
/// and single rules at the bounds of the checks.
#[test]
fn the_pam_checks_on_stacks() {
    let library = built_in();
    let state = |id: &str, service: &str, stack: &str| pam_state(&library, id, &[(service, stack)]);
    let (auth, password) = ("common-auth", "common-password");
    let (clean, finding) = ((State::Clean, None), (State::Finding, None));
    let checks = [
        ("pam-faildelay", "login", true),
        ("pam-faillock-present", auth, true),
        ("pam-lastlog", "login", true),
        ("pam-nullok-off", auth, false),
        ("pam-pwhistory-present", password, true),
        ("pam-pwquality-present", password, true),
        ("pam-unix-present", auth, true),
        ("pam-unix-strong-hash", password, false),
    ];
    for (id, service, needs_module) in checks {
        for value in ["absent", "none"] {
            let want = if needs_module { &finding } else { &clean };
            assert_eq!(state(id, service, value), *want, "{id} {value}");
        }
        for machine in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
            let stock_is_clean = matches!(id, "pam-unix-present" | "pam-unix-strong-hash");
            let want = if stock_is_clean { &clean } else { &finding };
            let stack = pam_stack(machine, service);
            assert_eq!(state(id, service, &stack), *want, "{id} {machine}");
        }
    }
    let over = format!("auth optional pam_faildelay.so delay={}", "9".repeat(40));
    let unexpected = (State::CheckFailed, Some("unexpected_value".to_string()));
    for (id, service, rule, want) in [
        (
            "pam-faildelay",
            "login",
            "auth optional pam_faildelay.so delay=3999999",
            &finding,
        ),
        (
            "pam-faildelay",
            "login",
            "auth optional pam_faildelay.so delay=4000000",
            &clean,
        ),
        (
            "pam-faildelay",
            "login",
            "auth optional pam_faildelay.so -",
            &finding,
        ),
        ("pam-faildelay", "login", over.as_str(), &unexpected),
        // Only authfail counts a failure, and only another line refuses a login after it.
        (
            "pam-faillock-present",
            auth,
            "auth requisite pam_faillock.so preauth",
            &finding,
        ),
        (
            "pam-faillock-present",
            auth,
            "auth [default=die] pam_faillock.so authfail",
            &finding,
        ),
        (
            "pam-faillock-present",
            auth,
            "auth requisite pam_faillock.so preauth\nauth [default=die] pam_faillock.so authfail",
            &clean,
        ),
        (
            "pam-faillock-present",
            auth,
            "auth [default=die] pam_faillock.so authfail\nauth required pam_faillock.so authsucc",
            &clean,
        ),
        (
            "pam-lastlog",
            "login",
            "session optional pam_lastlog.so -",
            &finding,
        ),
        (
            "pam-lastlog",
            "login",
            "session optional pam_lastlog.so showfailed",
            &clean,
        ),
        (
            "pam-lastlog",
            "login",
            "session optional pam_lastlog2.so -",
            &clean,
        ),
        (
            "pam-nullok-off",
            auth,
            "auth required pam_unix.so -",
            &clean,
        ),
        (
            "pam-pwquality-present",
            password,
            "password requisite pam_pwquality.so retry=3",
            &clean,
        ),
        (
            "pam-unix-present",
            auth,
            "auth required pam_deny.so -",
            &finding,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so sha512",
            &clean,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so obscure,yescrypt",
            &clean,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so md5",
            &finding,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so -",
            &finding,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so yescrypt,remember=5",
            &finding,
        ),
    ] {
        assert_eq!(state(id, service, rule), *want, "{id} {rule}");
        // A module given by path is the same module.
        let by_path = rule.replace(" pam_", " /usr/lib/x86_64-linux-gnu/security/pam_");
        assert_eq!(state(id, service, &by_path), *want, "{id} {by_path}");
    }
    // The module keeps the last hash word, so a weak one beside a strong one is a finding.
    for weak in ["bigcrypt", "blowfish", "gost_yescrypt", "md5", "sha256"] {
        for words in [format!("yescrypt,{weak}"), format!("{weak},sha512")] {
            let rule = format!("password required pam_unix.so obscure,{words}");
            assert_eq!(
                state("pam-unix-strong-hash", password, &rule),
                finding,
                "{rule}"
            );
        }
    }
    let history = |arguments: &str| {
        let rule = format!("password requisite pam_pwhistory.so {arguments}");
        state("pam-pwhistory-present", password, &rule)
    };
    assert_eq!(history("remember=24,enforce_for_root,use_authtok"), clean);
    for arguments in [
        "remember=23,enforce_for_root,use_authtok",
        "enforce_for_root,use_authtok",
        "remember=24,use_authtok",
        "remember=24,enforce_for_root",
        "-",
    ] {
        assert_eq!(history(arguments), finding, "{arguments}");
    }
    // A complete line of a cut stack proves only a finding of any_line.
    let cut = |id: &str, service: &str, lines: &str| {
        let reads = [(key(Fact::PamStack, &[service]), partial(lines))];
        evaluate(&get(&library, id), Some("debian 13"), &reads, &[]).state
    };
    let weak = "password required pam_unix.so md5\npassword re";
    assert_eq!(cut("pam-unix-strong-hash", password, weak), State::Finding);
    let weak = "password required pam_unix.so md5";
    assert_eq!(
        cut("pam-unix-strong-hash", password, weak),
        State::CheckFailed
    );
    let kept = "password required pam_unix.so yescrypt,remember=5\npassword re";
    assert_eq!(cut("pam-unix-strong-hash", password, kept), State::Finding);
    let slow = "auth optional pam_faildelay.so delay=1\nauth re";
    assert_eq!(cut("pam-faildelay", "login", slow), State::CheckFailed);
}

/// An argument on the line of a module beats the file of the module, in both directions.
#[test]
fn the_arguments_of_a_module_beat_its_file() {
    let library = built_in();
    let auth = |arguments: &str| {
        format!(
            "auth requisite pam_faillock.so preauth{arguments}\n\
             auth [default=die] pam_faillock.so authfail{arguments}"
        )
    };
    let password =
        |arguments: &str| format!("password requisite pam_pwquality.so retry=3{arguments}");
    // The id, the setting, and a weak and a strong value of it.
    for (id, setting, weak, strong) in [
        ("pam-faillock-deny", "faillock deny", "100", "5"),
        ("pam-faillock-deny", "faillock deny", "0", "3"),
        (
            "pam-faillock-interval",
            "faillock fail_interval",
            "60",
            "900",
        ),
        (
            "pam-faillock-unlock-time",
            "faillock unlock_time",
            "60",
            "0",
        ),
        ("pam-pwquality-minlen", "pwquality minlen", "8", "14"),
        ("pam-pwquality-difok", "pwquality difok", "1", "8"),
        ("pam-pwquality-classes", "pwquality minclass", "1", "4"),
    ] {
        let (file, name) = setting.split_once(' ').unwrap();
        let (service, stack): (&str, &dyn Fn(&str) -> String) = match file {
            "faillock" => ("common-auth", &auth),
            _ => ("common-password", &password),
        };
        let state = |file: &str, arguments: &str| {
            let stack = stack(arguments);
            pam_state(&library, id, &[(setting, file), (service, &stack)]).0
        };
        let set = |value: &str| format!(",{name}={value}");
        assert_eq!(state(strong, ""), State::Clean, "{id}");
        assert_eq!(state(weak, ""), State::Finding, "{id}");
        assert_eq!(state(strong, &set(weak)), State::Finding, "{id}");
        assert_eq!(state(weak, &set(strong)), State::Clean, "{id}");
        assert_eq!(state("unset", &set(strong)), State::Clean, "{id}");
        // The last of a repeated argument counts, and a value that is not printed leaves the file.
        let twice = format!("{}{}", set(strong), set(weak));
        assert_eq!(state(strong, &twice), State::Finding, "{id}");
        assert_eq!(state(weak, ",<blanked>"), State::Finding, "{id}");
    }
    for (id, setting, service, stack) in [
        (
            "pam-faillock-audit",
            "faillock audit",
            "common-auth",
            auth(",audit"),
        ),
        (
            "pam-faillock-root",
            "faillock even_deny_root",
            "common-auth",
            auth(",even_deny_root"),
        ),
        (
            "pam-pwquality-root",
            "pwquality enforce_for_root",
            "common-password",
            password(",enforce_for_root"),
        ),
    ] {
        let state =
            |stack: &str| pam_state(&library, id, &[(setting, "unset"), (service, stack)]).0;
        assert_eq!(state(&stack), State::Clean, "{id}");
        // One line without the word leaves the file for that line.
        let module = stack.split(' ').nth(2).unwrap();
        let other = format!("{stack}\nauth required {module} -");
        assert_eq!(state(&other), State::Finding, "{id}");
    }
    // A credit on the line takes away the class that the file asks for.
    let credits = |stack: &str| {
        let values = [
            ("pwquality dcredit", "-1"),
            ("pwquality ucredit", "-1"),
            ("pwquality lcredit", "-1"),
            ("pwquality ocredit", "-1"),
            ("common-password", stack),
        ];
        pam_state(&library, "pam-pwquality-classes", &values).0
    };
    assert_eq!(credits(&password("")), State::Clean);
    assert_eq!(credits(&password(",dcredit=0")), State::Finding);
    assert_eq!(credits(&password(",dcredit=0,minclass=4")), State::Clean);
}

#[test]
fn planted_and_clean_values() {
    let library = built_in();
    let readme = fs::read_to_string(repo().join("range/README.md")).unwrap();
    // The values of the table "What is planted where": the argument, the value on a planted
    // machine and the value on a clean machine.
    for (id, fact, argument, planted, clean) in [
        (
            "ssh-password-login",
            Fact::SshPasswordLogin,
            None,
            "enabled",
            "disabled",
        ),
        (
            "default-account-unlocked",
            Fact::AccountState,
            Some("guest"),
            "unlocked",
            "absent",
        ),
        (
            "management-port-public",
            Fact::Listening,
            Some("8080"),
            "non-local firewall=allowed",
            "not-listening",
        ),
    ] {
        let row = readme
            .lines()
            .find(|l| l.starts_with(&format!("| `{id}` |")))
            .unwrap_or_else(|| panic!("no row {id} in range/README.md"));
        for value in [planted, clean] {
            assert!(row.contains(&format!("`{value}`")), "{id}: {value}");
        }
        let check = get(&library, id);
        // Every read but the planted one gives the clean value.
        let values = |value: &str| -> Vec<(ReadKey, String)> {
            check
                .needed_reads()
                .into_iter()
                .map(|k| {
                    let planted_read =
                        k.fact == fact && k.words.first().map(String::as_str) == argument;
                    let v = if planted_read { value } else { clean };
                    (k, v.to_string())
                })
                .collect()
        };
        for distribution in RELEASES {
            let planted_values = values(planted);
            let planted_refs: Vec<(ReadKey, &str)> = planted_values
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str()))
                .collect();
            let key = argument.unwrap_or(fact.name()).to_string();
            assert_eq!(
                state_of(&check, distribution, &planted_refs),
                (State::Finding, None, vec![key]),
                "{id} {distribution}"
            );
            let clean_values = values(clean);
            let clean_refs: Vec<(ReadKey, &str)> = clean_values
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str()))
                .collect();
            assert_eq!(
                state_of(&check, distribution, &clean_refs),
                (State::Clean, None, vec![]),
                "{id} {distribution}"
            );
        }
        assert_eq!(
            state_of(&check, "ubuntu 26.04", &[]).0,
            State::Skipped,
            "{id}"
        );
    }
}

/// The evaluation of `boot-os-supported` on a target of this release, on the day `today`.
fn support_on(release: &str, today: &str) -> Evaluation {
    get(&built_in(), "boot-os-supported").evaluate(&Context {
        distribution: Some(release),
        reads: &BTreeMap::from([(key(Fact::OsRelease, &[]), complete(release))]),
        requirements: &BTreeMap::new(),
        today,
    })
}

#[test]
fn a_release_past_its_free_support_is_a_finding() {
    let finding = |release: &str, today: &str, fields: &[&str]| {
        let e = support_on(release, today);
        assert_eq!(e.state, library::State::Finding, "{release} {today}");
        assert_eq!(e.reason, None, "{release} {today}");
        let fields: Vec<&str> = std::iter::once(release)
            .chain(fields.iter().copied())
            .collect();
        assert_eq!(e.items, [item("os_release", &fields)], "{release} {today}");
    };
    let clean = |release: &str, today: &str| {
        let e = support_on(release, today);
        assert_eq!(e.state, library::State::Clean, "{release} {today}");
        assert!(e.reason.is_none() && e.items.is_empty());
    };
    for release in [
        "debian 13",
        "debian 12",
        "ubuntu 26.04",
        "ubuntu 24.04",
        "ubuntu 22.04",
    ] {
        clean(release, "2026-12-22");
    }
    // Past the free support, with extended support that still runs.
    finding(
        "debian 11",
        "2026-12-22",
        &[
            "free security support ended 2026-08-31",
            "Debian ELTS until 2031-06-30",
        ],
    );
    finding(
        "ubuntu 20.04",
        "2026-12-22",
        &[
            "free security support ended 2025-05-31",
            "Ubuntu Pro until 2030-05-31",
            "Ubuntu Pro with the Legacy add-on until 2035-05-31",
        ],
    );
    // Between the ends of two programmes.
    finding(
        "ubuntu 16.04",
        "2026-12-22",
        &[
            "free security support ended 2021-04-30",
            "Ubuntu Pro ended 2026-05-31",
            "Ubuntu Pro with the Legacy add-on until 2031-05-31",
        ],
    );
    // Past all support. These two are the oldest releases of the table.
    finding(
        "debian 7",
        "2026-12-22",
        &[
            "free security support ended 2018-05-31",
            "Debian ELTS ended 2020-06-30",
        ],
    );
    finding(
        "ubuntu 12.04",
        "2026-12-22",
        &[
            "free security support ended 2017-04-28",
            "Ubuntu Pro ended 2019-04-30",
        ],
    );
    finding(
        "ubuntu 23.10",
        "2026-12-22",
        &[
            "free security support ended 2024-07-11",
            "no extended support",
        ],
    );
    // The day before an end, the day of the end and the day after.
    clean("ubuntu 22.04", "2027-05-30");
    for today in ["2027-05-31", "2027-06-01"] {
        finding(
            "ubuntu 22.04",
            today,
            &[
                "free security support ended 2027-05-31",
                "Ubuntu Pro until 2032-05-31",
                "Ubuntu Pro with the Legacy add-on until 2037-05-31",
            ],
        );
    }
    for (today, word) in [
        ("2031-06-29", "until"),
        ("2031-06-30", "ended"),
        ("2031-07-01", "ended"),
    ] {
        finding(
            "debian 11",
            today,
            &[
                "free security support ended 2026-08-31",
                &format!("Debian ELTS {word} 2031-06-30"),
            ],
        );
    }
}

#[test]
fn a_release_that_the_table_does_not_hold_is_never_clean() {
    for release in ["debian 99", "debian 6", "ubuntu 27.04", "ubuntu 24.04.1"] {
        for today in ["2026-12-22", "2099-01-01"] {
            let e = support_on(release, today);
            assert_eq!(e.state, library::State::CheckFailed, "{release}");
            assert_eq!(e.reason.as_deref(), Some("release_unknown"), "{release}");
            assert!(e.items.is_empty());
        }
    }
    // Another distribution has no line.
    assert_eq!(
        support_on("fedora 40", "2026-12-22").state,
        library::State::Skipped
    );
}

#[test]
fn a_day_before_the_table_was_read_is_never_clean() {
    assert_eq!(checks::tables::RELEASES_READ_ON, "2026-12-22");
    for release in ["debian 13", "debian 10", "debian 99"] {
        for today in [
            "2026-12-21",
            "1970-01-01",
            "",
            "2026-13-01",
            "9999",
            "2027-1-1",
        ] {
            let e = support_on(release, today);
            assert_eq!(e.state, library::State::CheckFailed, "{release} {today:?}");
            assert_eq!(
                e.reason.as_deref(),
                Some("clock_too_early"),
                "{release} {today:?}"
            );
        }
        let reason = support_on(release, "2026-12-22").reason;
        assert_ne!(reason.as_deref(), Some("clock_too_early"), "{release}");
    }
}

#[test]
fn reversible_checks_plan_the_apply_words() {
    let library = built_in();
    let inputs = PlanInputs::default();
    let item = |key: &str, field: &str| FindingItem {
        key: key.to_string(),
        fields: vec![field.to_string()],
    };
    let plan = get(&library, "ssh-password-login")
        .plan(&item("ssh_password_login", "enabled"), &inputs)
        .unwrap();
    assert_eq!(plan.step, StepType::SshDisablePasswordLogin);
    assert!(plan.words.is_empty());
    assert_eq!(plan.health, [HealthSpec::SshReconnect]);
    assert!(plan.expected_closed_ports.is_empty());

    let plan = get(&library, "default-account-unlocked")
        .plan(&item("guest", "unlocked"), &inputs)
        .unwrap();
    assert_eq!(plan.step, StepType::AccountLock);
    assert_eq!(plan.words, ["guest"]);
    assert_eq!(plan.health, [HealthSpec::SshReconnect]);
    assert!(plan.expected_closed_ports.is_empty());

    let plan = get(&library, "management-port-public")
        .plan(&item("8080", "non-local firewall=allowed"), &inputs)
        .unwrap();
    assert_eq!(plan.step, StepType::FirewallRestrictPort);
    assert_eq!(
        plan.words,
        ["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"]
    );
    assert_eq!(
        plan.health,
        [
            HealthSpec::SshReconnect,
            HealthSpec::TcpConnect { port: 8080 }
        ]
    );
    assert_eq!(plan.expected_closed_ports, [8080]);

    assert_eq!(
        get(&library, "package-below-fixed").plan(&item("libde265-0", "1.0.0"), &inputs),
        Err(NoPlan::HumanOnly)
    );
    // The fix of these checks is a step type that the helper does not perform yet.
    for id in ["firewall-default-drop", "firewall-loopback-only-local"] {
        let check = get(&library, id);
        assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
        assert_eq!(
            check.plan(&item("none", "none"), &inputs),
            Err(NoPlan::NotYetAvailable),
            "{id}"
        );
    }
    assert_eq!(get(&library, "ssh-password-login").no_plan(), None);
}

// --- The checks of sudo -----------------------------------------------------------------------

/// The state, the reason and the item keys of a check of `sudo` with this outcome of each read.
fn sudo_state(id: &str, reads: &[(ReadKey, ReadOutcome)]) -> (State, Option<String>, Vec<String>) {
    let e = evaluate(&get(&built_in(), id), Some("debian 13"), reads, &[]);
    let keys = e.items.into_iter().map(|i| i.key).collect();
    (e.state, e.reason, keys)
}

/// The key of the one read of a check of `sudo`, other than `su-restricted`.
fn sudo_read(id: &str) -> ReadKey {
    let reads = get(&built_in(), id).needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    reads[0].clone()
}

/// Each check of `sudo` that reads one fact, on its clean values and on the values that it finds,
/// with the item of each. The unset value of the fact is among them.
#[test]
fn the_sudo_checks_on_values() {
    const META: &str = "sudoers";
    const GLOBAL: &str = "sudo_defaults";
    type Row = (
        &'static str,
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    );
    let rows: [Row; 9] = [
        (
            "sudo-all-rules-listed",
            &[
                "none",
                "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers %admin ALL - ALL\n/etc/sudoers %sudo ALL:ALL - ALL",
                "/etc/sudoers.d/a guest ALL NOPASSWD /bin/ls",
            ],
            &[
                (
                    "/etc/sudoers %sudo ALL:ALL - ALL\n/etc/sudoers.d/a guest ALL - ALL",
                    "/etc/sudoers.d/a guest ALL - ALL",
                ),
                (
                    "/etc/sudoers root,guest ALL - ALL",
                    "/etc/sudoers root,guest ALL - ALL",
                ),
            ],
        ),
        (
            "sudo-installed",
            &["1.9.16p2-3", "1.9.15p5-3ubuntu5"],
            &[("not-installed", "sudo")],
        ),
        (
            "sudo-logfile",
            &[
                "logfile /var/log/sudo.log all",
                "logfile /x all\nuse_pty - all",
            ],
            &[
                ("none", GLOBAL),
                ("use_pty - all", GLOBAL),
                ("!logfile - all", GLOBAL),
                ("logfile /x user", GLOBAL),
            ],
        ),
        (
            "sudo-no-authenticate",
            &[
                "none",
                "authenticate - all",
                "!exempt_group - all\nuse_pty - all",
            ],
            &[
                ("!authenticate - all", "!authenticate"),
                ("!authenticate - user\nuse_pty - all", "!authenticate"),
                ("exempt_group set all\nuse_pty - all", "exempt_group"),
            ],
        ),
        (
            "sudo-nopasswd-rules",
            &[
                "none",
                "/etc/sudoers root ALL:ALL - ALL",
                "/etc/sudoers.d/a guest ALL PASSWD ALL",
            ],
            &[
                (
                    "/etc/sudoers.d/a guest ALL NOPASSWD ALL",
                    "/etc/sudoers.d/a guest ALL NOPASSWD ALL",
                ),
                (
                    "/etc/sudoers.d/a guest - NOEXEC,NOPASSWD /bin/ls",
                    "/etc/sudoers.d/a guest - NOEXEC,NOPASSWD /bin/ls",
                ),
            ],
        ),
        (
            "sudo-timestamp-timeout",
            &[
                "none",
                "use_pty - all",
                "timestamp_timeout 15 all",
                "timestamp_timeout 0 all",
            ],
            &[
                ("timestamp_timeout 16 all", "timestamp_timeout"),
                ("timestamp_timeout -1 all", "timestamp_timeout"),
                ("timestamp_timeout 60 user", "timestamp_timeout"),
            ],
        ),
        (
            "sudo-use-pty",
            &["use_pty - all", "!use_pty - user\nuse_pty - all"],
            &[
                ("none", GLOBAL),
                ("env_reset - all", GLOBAL),
                ("!use_pty - all", GLOBAL),
                ("use_pty - user", GLOBAL),
            ],
        ),
        (
            "sudoers-dropin-perms",
            &[
                "absent",
                "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b file 0400 root adm",
                // sudo skips a folder.
                "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b directory 0755 guest root",
            ],
            &[
                (
                    "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b file 0640 root root",
                    "/etc/sudoers.d/b",
                ),
                ("/etc/sudoers.d/a file 0600 root root", "/etc/sudoers.d/a"),
                ("/etc/sudoers.d/a file 0440 guest root", "/etc/sudoers.d/a"),
                (
                    "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b link 0777 root root",
                    "/etc/sudoers.d/b",
                ),
            ],
        ),
        (
            "sudoers-perms",
            &["absent", "file 0440 root root", "file 0400 root adm"],
            &[
                ("file 0640 root root", META),
                ("file 0600 root root", META),
                ("file 0440 guest root", META),
                ("link 0777 root root", META),
            ],
        ),
    ];
    for (id, clean, finding) in rows {
        let read = sudo_read(id);
        for value in clean {
            let got = sudo_state(id, &[(read.clone(), complete(value))]);
            assert_eq!(got, (State::Clean, None, vec![]), "{id} {value:?}");
        }
        for (value, item) in finding {
            let got = sudo_state(id, &[(read.clone(), complete(value))]);
            let want = (State::Finding, None, vec![item.to_string()]);
            assert_eq!(got, want, "{id} {value:?}");
        }
        // A read that failed is never clean, and neither is a fact that the helper does not know.
        for (reason, state) in [
            ("read_failed", State::CheckFailed),
            ("helper_too_old", State::NotChecked),
        ] {
            let got = sudo_state(id, &[(read.clone(), failed(reason))]);
            assert_eq!(got, (state, Some(reason.to_string()), vec![]), "{id}");
        }
    }
    // A timeout that sudo does not read as minutes.
    let read = sudo_read("sudo-timestamp-timeout");
    assert_eq!(
        sudo_state(
            "sudo-timestamp-timeout",
            &[(read, complete("timestamp_timeout set all"))]
        ),
        (
            State::CheckFailed,
            Some("unexpected_value".to_string()),
            vec![]
        )
    );
    // The complete lines of a partial value prove a finding and never a clean state.
    let read = sudo_read("sudoers-dropin-perms");
    for (mode, want) in [
        (
            "0644",
            (State::Finding, None, vec!["/etc/sudoers.d/a".to_string()]),
        ),
        (
            "0440",
            (State::CheckFailed, Some("read_failed".to_string()), vec![]),
        ),
    ] {
        let value = format!("/etc/sudoers.d/a file {mode} root root\n/etc/sudoers.d/b fi");
        let outcome = ReadOutcome::Partial {
            value,
            reason: "read_failed".to_string(),
        };
        let got = sudo_state("sudoers-dropin-perms", &[(read.clone(), outcome)]);
        assert_eq!(got, want, "{mode}");
    }
}

/// `su-restricted` on the stock stack of each distribution with rules added to its end, and on the
/// members of `sugroup`.
#[test]
fn su_is_restricted_to_one_empty_group() {
    let id = "su-restricted";
    let (su, groups) = (key(Fact::PamStack, &["su"]), key(Fact::Groups, &[]));
    assert_eq!(
        get(&built_in(), id).needed_reads(),
        [su.clone(), groups.clone()]
    );
    let run = |stack: ReadOutcome, members: ReadOutcome| {
        sudo_state(id, &[(su.clone(), stack), (groups.clone(), members)])
    };
    let clean = (State::Clean, None, vec![]);
    let finding = |item: &str| (State::Finding, None, vec![item.to_string()]);
    let good = "auth required pam_wheel.so use_uid,group=sugroup";
    let empty = "root 0 -\nsugroup 1000 -";
    for machine in ["debian-13", "ubuntu-24.04"] {
        let stock = pam_stack(machine, "su");
        let with = |rules: &str| complete(&format!("{stock}\n{rules}"));
        assert_eq!(run(complete(&stock), complete(empty)), finding("su"));
        assert_eq!(run(with(good), complete(empty)), clean, "{machine}");
        // An absent group lets nobody in: pam_wheel fails for every caller.
        assert_eq!(run(with(good), complete("root 0 -")), clean, "{machine}");
        assert_eq!(
            run(with(good), complete("root 0 -\nsugroup 1000 guest")),
            finding("sugroup"),
            "{machine}"
        );
        for rules in [
            "auth required pam_wheel.so use_uid",
            "auth required pam_wheel.so group=sugroup",
            "auth required pam_wheel.so use_uid,group=wheel",
            "auth sufficient pam_wheel.so use_uid,group=sugroup",
            "account required pam_wheel.so use_uid,group=sugroup",
            // A deny rule on an empty group blocks nobody.
            "auth required pam_wheel.so deny,use_uid,group=sugroup",
            // Members of another group come in without a password. The fact blanks `trust`.
            "auth sufficient pam_wheel.so <blanked>\nauth required pam_wheel.so use_uid,group=sugroup",
        ] {
            let got = run(with(rules), complete(empty));
            assert_eq!(got.0, State::Finding, "{machine} {rules}");
            assert_eq!(got.2.iter().filter(|k| *k != "su").count(), 0, "{rules}");
        }
    }
    let requisite = good.replace("required", "requisite");
    assert_eq!(run(complete(&requisite), complete(empty)), clean);
    for unset in ["absent", "none"] {
        assert_eq!(run(complete(unset), complete(empty)), finding("su"));
    }
    // One read that the helper does not know leaves the check open, unless the other read decides.
    let old = || failed("helper_too_old");
    let reason = |state, reason: &str| (state, Some(reason.to_string()), vec![]);
    assert_eq!(
        run(complete(good), old()),
        reason(State::NotChecked, "helper_too_old")
    );
    assert_eq!(
        run(old(), complete("sugroup 1000 guest")),
        finding("sugroup")
    );
    assert_eq!(
        run(failed("read_failed"), old()),
        reason(State::CheckFailed, "read_failed")
    );
}

/// The fixes of `sudo` are steps that the helper does not perform yet, so no finding gets a plan.
#[test]
fn the_sudo_checks_give_no_plan() {
    let library = built_in();
    for check in library.profile("strict").unwrap() {
        if check.area() != "sudo" {
            continue;
        }
        let id = check.id();
        let want = if check.class() == Class::Reversible {
            NoPlan::NotYetAvailable
        } else {
            NoPlan::HumanOnly
        };
        assert_eq!(check.no_plan(), Some(want), "{id}");
        assert!(!check.step_is_performed(), "{id}");
        assert_eq!(
            check.plan(&item("x", &["x"]), &PlanInputs::default()),
            Err(want),
            "{id}"
        );
    }
}

/// The field comparisons on the two file facts, and the keys of their items.
#[test]
fn field_comparisons_on_the_file_facts() {
    for (table, file, glob) in [
        (r#"2 = { mode_exceeds = "0440" }"#, true, false),
        (r#"3 = { mode_exceeds = "0440" }"#, false, true),
        (r#"3 = { owner_not = "root" }"#, true, false),
        (r#"4 = { owner_not = "root" }"#, true, true),
        (r#"5 = { group_not_in = ["root", "adm"] }"#, false, true),
        (r#"1 = { equals = "link" }"#, true, false),
        (r#"1 = { equals = "/etc/sudoers.d/a" }"#, false, true),
        (r#"6 = { owner_not = "root" }"#, false, false),
        (r#"2 = { equals = "symlink" }"#, false, false),
        (r#"2 = { int_above = 440 }"#, false, false),
    ] {
        for name in ["any_line", "no_line"] {
            let c = comparison(&format!("{{ {name} = {{ {table} }} }}"));
            assert_eq!(c.fits(Fact::FileMeta.value_form()), file, "{name} {table}");
            assert_eq!(c.fits(Fact::GlobMeta.value_form()), glob, "{name} {table}");
        }
    }
    let e = evaluate(
        &get(&built_in(), "sudoers-perms"),
        Some("debian 13"),
        &[(sudo_read("sudoers-perms"), complete("file 0644 guest root"))],
        &[],
    );
    // Both reads find the file, and the one item stays one.
    assert_eq!(
        e.items,
        [item("sudoers", &["file", "0644", "guest", "root"])]
    );
}

// --- The library API ---------------------------------------------------------------------------

/// Parses one comparison from its TOML text, such as `{ equals = "a" }`.
fn comparison(text: &str) -> Comparison {
    let value: toml::Value =
        toml::from_str::<toml::Table>(&format!("c = {text}")).unwrap()["c"].clone();
    Comparison::parse(&value).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn comparison_refused(text: &str) {
    let value: toml::Value =
        toml::from_str::<toml::Table>(&format!("c = {text}")).unwrap()["c"].clone();
    assert!(
        matches!(
            Comparison::parse(&value),
            Err(FormatError::BadComparison(_))
        ),
        "{text}"
    );
}

fn item(key: &str, fields: &[&str]) -> FindingItem {
    FindingItem {
        key: key.to_string(),
        fields: fields.iter().map(|f| f.to_string()).collect(),
    }
}

/// Evaluates the comparison of `text` on each value: `clean` gives no item, `finding` the item
/// keyed by `key` with the value, and `unreadable` `Unexpected::Value`.
fn compares(text: &str, clean: &[&str], finding: &[&str], unreadable: &[&str]) {
    let c = comparison(text);
    for value in clean {
        assert_eq!(
            c.evaluate("k", value, TODAY),
            Ok(Vec::new()),
            "{text} {value:?}"
        );
    }
    for value in finding {
        assert_eq!(
            c.evaluate("k", value, TODAY),
            Ok(vec![item("k", &[value])]),
            "{text} {value:?}"
        );
    }
    for value in unreadable {
        assert_eq!(
            c.evaluate("k", value, TODAY),
            Err(Unexpected::Value),
            "{text} {value:?}"
        );
    }
}

#[test]
fn value_comparisons() {
    compares("{ equals = \"enabled\" }", &["disabled"], &["enabled"], &[]);
    compares("{ not_equals = \"0\" }", &["0"], &["1", ""], &[]);
    compares("{ in = [\"a\", \"b\"] }", &["c"], &["a", "b"], &[]);
    compares("{ not_in = [\"a\", \"b\"] }", &["a", "b"], &["c"], &[]);
    compares(
        "{ int_below = 5 }",
        &["5", "6"],
        &["4", "-1"],
        &["x", "", "5.0", "-"],
    );
    compares(
        "{ int_above = 99999 }",
        &["99999", "-3"],
        &["100000"],
        &["unset", "1e6"],
    );
    compares(
        "{ mode_exceeds = \"0644\" }",
        &["0644", "0600", "0400"],
        &["0664", "0755", "4644"],
        &["644", "0648", "rw-r--r--"],
    );
    compares("{ owner_not = \"root\" }", &["root"], &["daemon"], &[]);
    compares(
        "{ group_not_in = [\"root\", \"shadow\"] }",
        &["root", "shadow"],
        &["users"],
        &[],
    );
    compares(
        "{ word_missing = \"noexec\" }",
        &["rw,nosuid,noexec", "a noexec"],
        &["rw,nosuid", ""],
        &[],
    );
    compares(
        "{ word_present = \"nullok\" }",
        &["pam_unix.so try_first_pass"],
        &["pam_unix.so nullok", "a,nullok"],
        &[],
    );
    compares(
        "{ list_has_any = [\"3des-cbc\", \"arcfour\"] }",
        &[
            "aes128-ctr,aes256-ctr",
            "aes128-ctr\n3des-cbc-x",
            "3des\n-cbc",
        ],
        &[
            "aes128-ctr,3des-cbc",
            "arcfour",
            "arcfour\naes128-ctr",
            "aes128-ctr\n3des-cbc\naes256-ctr",
            "aes128-ctr\naes256-ctr, arcfour",
        ],
        &[],
    );
    compares(
        "{ base_name = \"pam_unix.so\" }",
        &["pam_unix.so.bak", "/pam_unix.so/", "xpam_unix.so", "-"],
        &["pam_unix.so", "/lib/security/pam_unix.so", "/pam_unix.so"],
        &[],
    );
    compares(
        "{ not_empty = true }",
        &["none", "", "\n"],
        &["p1", "p1\np2", "\np1"],
        &[],
    );
    compares(
        "{ version_below = \"1.0.15-1+deb13u1\" }",
        &["1.0.15-1+deb13u1", "1.0.16-1", "not-installed"],
        &["1.0.15-1", "1.0.14-2+deb13u3"],
        &["installed", ""],
    );
}

#[test]
fn line_comparisons() {
    let value = "alice 1000 users\nbob 0 root\ncarol 0 wheel";
    // has_line: one item per matching line, keyed by the line.
    let c = comparison("{ has_line = \"p2\" }");
    assert_eq!(
        c.evaluate("pending", "p1\np2", TODAY),
        Ok(vec![item("p2", &[])])
    );
    assert_eq!(c.evaluate("pending", "p1", TODAY), Ok(Vec::new()));
    // lacks_line: one item keyed by the read's key, with the given text.
    let c = comparison("{ lacks_line = \"p2\" }");
    assert_eq!(c.evaluate("pending", "p1\np2", TODAY), Ok(Vec::new()));
    assert_eq!(
        c.evaluate("pending", "p1", TODAY),
        Ok(vec![item("pending", &["p2"])])
    );
    // any_line: one item per matching line, keyed by field 1, with its fields.
    let c = comparison("{ any_line = { 2 = { equals = \"0\" }, 3 = { not_equals = \"root\" } } }");
    assert_eq!(
        c.evaluate("accounts", value, TODAY),
        Ok(vec![item("carol", &["carol", "0", "wheel"])])
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000 users", TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000", TODAY),
        Err(Unexpected::Value)
    );
    let c = comparison("{ any_line = { 2 = { int_below = 1000 } } }");
    assert_eq!(
        c.evaluate("accounts", "alice x users", TODAY),
        Err(Unexpected::Value)
    );
    // no_line: one item keyed by the read's key, with the field numbers of the table.
    let c = comparison("{ no_line = { 1 = { equals = \"dave\" }, 3 = { equals = \"users\" } } }");
    assert_eq!(
        c.evaluate("accounts", value, TODAY),
        Ok(vec![item("accounts", &["1", "3"])])
    );
    let c = comparison("{ no_line = { 1 = { equals = \"alice\" } } }");
    assert_eq!(c.evaluate("accounts", value, TODAY), Ok(Vec::new()));
    // A key of two argument words, as config_value has.
    let c = comparison("{ lacks_line = \"persistent\" }");
    assert_eq!(
        c.evaluate("journald Storage", "auto", TODAY),
        Ok(vec![item("journald Storage", &["persistent"])])
    );
    let c = comparison("{ not_equals = \"persistent\" }");
    assert_eq!(
        c.evaluate("journald Storage", "auto", TODAY),
        Ok(vec![item("journald Storage", &["auto"])])
    );
    // duplicate_field: one item per shared value, with field 1 of each line that shares it.
    let c = comparison("{ duplicate_field = 2 }");
    assert_eq!(
        c.evaluate("accounts", value, TODAY),
        Ok(vec![item("0", &["bob", "carol"])])
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000\nbob 1001", TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000\nbob", TODAY),
        Err(Unexpected::Value)
    );
}

/// A value of exactly `none` has no line, so no field of it is missing.
#[test]
fn none_has_no_line() {
    let relative = "{ 2 = { equals = \"relative\" } }";
    for text in [
        format!("{{ any_line = {relative} }}"),
        "{ any_line = { 1 = { not_equals = \"/bin/sh\" } } }".to_string(),
        "{ duplicate_field = 1 }".to_string(),
        "{ duplicate_field = 2 }".to_string(),
    ] {
        assert_eq!(
            comparison(&text).evaluate("k", "none", TODAY),
            Ok(Vec::new()),
            "{text}"
        );
    }
    let c = comparison(&format!("{{ no_line = {relative} }}"));
    assert_eq!(c.evaluate("k", "none", TODAY), Ok(vec![item("k", &["2"])]));
    // Only the whole value: a line `none` among others is a line.
    let c = comparison(&format!("{{ any_line = {relative} }}"));
    assert_eq!(
        c.evaluate("k", "none\n. relative", TODAY),
        Err(Unexpected::Value)
    );
}

/// A false field comparison settles a line, also when another field cannot be read.
#[test]
fn a_false_field_settles_the_line() {
    let c = comparison("{ any_line = { 1 = { equals = \"tmout\" }, 2 = { int_above = 900 } } }");
    let settings = |tmout: &str| format!("umask_system unset -\numask_root other -\ntmout {tmout}");
    assert_eq!(
        c.evaluate("k", &settings("600 readonly"), TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("k", &settings("901 readonly"), TODAY),
        Ok(vec![item("tmout", &["tmout", "901", "readonly"])])
    );
    // With no false comparison, the field that cannot be read is an error.
    assert_eq!(
        c.evaluate("k", &settings("unset not-readonly"), TODAY),
        Err(Unexpected::Value)
    );
    // The order of the table changes nothing.
    let c = comparison("{ any_line = { 1 = { int_above = 1 }, 2 = { equals = \"b\" } } }");
    assert_eq!(c.evaluate("k", "x a", TODAY), Ok(Vec::new()));
    assert_eq!(c.evaluate("k", "x b", TODAY), Err(Unexpected::Value));
    let c = comparison("{ no_line = { 1 = { int_above = 1 }, 2 = { equals = \"b\" } } }");
    assert_eq!(
        c.evaluate("k", "x a", TODAY),
        Ok(vec![item("k", &["1", "2"])])
    );
    assert_eq!(c.evaluate("k", "x b", TODAY), Err(Unexpected::Value));
    // A missing field stays an error, beside a false comparison on either side.
    for table in [
        "{ 1 = { equals = \"b\" }, 3 = { equals = \"c\" } }",
        "{ 1 = { equals = \"a\" }, 3 = { equals = \"c\" } }",
    ] {
        for name in ["any_line", "no_line"] {
            let c = comparison(&format!("{{ {name} = {table} }}"));
            assert_eq!(
                c.evaluate("k", "a x", TODAY),
                Err(Unexpected::Value),
                "{name} {table}"
            );
        }
    }
    let c = comparison("{ no_line = { 1 = { equals = \"tmout\" }, 2 = { int_below = 901 } } }");
    assert_eq!(
        c.evaluate("k", &settings("900 readonly"), TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("k", &settings("901 readonly"), TODAY),
        Ok(vec![item("k", &["1", "2"])])
    );
}

/// The keys of the items that any of the comparisons finds in the value of the fact, which must
/// be one that the fact can print.
fn found(fact: Fact, value: &str, comparisons: &[&str]) -> Vec<String> {
    assert!(fact.can_print(value), "{value}");
    let mut keys = BTreeSet::new();
    for text in comparisons {
        let c = comparison(text);
        assert!(c.fits(fact.value_form()), "{text}");
        let items = c
            .evaluate(fact.name(), value, TODAY)
            .unwrap_or_else(|_| panic!("{text}: unexpected value"));
        keys.extend(items.into_iter().map(|i| i.key));
    }
    keys.into_iter().collect()
}

/// The conditions that docs/designs/check_library_catalogue.md names for the facts of the
/// account and login files, on example values.
#[test]
fn conditions_of_the_catalogue() {
    let accounts = "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0700 yes yes\n\
                    toor 0 0 /bin/bash locked 0 99999 7 -1 -1 no yes 0700 yes yes\n\
                    sys 3 3 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes 0777 yes no\n\
                    ann 1000 1000 /bin/bash set 0 365 7 30 -1 no yes 0750 no yes\n\
                    bob 1001 1001 /bin/bash empty -1 -1 -1 -1 -1 yes no 0755 no yes\n\
                    cid 1002 1002 /bin/bash set 0 400 7 60 -1 no yes 0700 no no\n\
                    dee 1003 1003 /bin/bash in-passwd -1 -1 -1 -1 -1 no yes absent no -\n\
                    eve 1004 1004 /bin/bash set 0 365 7 30 -1 no yes unreadable no -\n\
                    sync 4 65534 /bin/sync locked 0 99999 7 -1 -1 no yes 0755 yes no";
    let nologin = format!("4 = {{ not_in = {NO_LOGIN_SHELLS:?} }}");
    let find = |comparisons: &[&str]| found(Fact::Accounts, accounts, comparisons);
    assert_eq!(find(&["{ duplicate_field = 2 }"]), ["0"]);
    assert_eq!(
        find(&["{ any_line = { 5 = { equals = \"empty\" } } }"]),
        ["bob"]
    );
    assert_eq!(
        find(&["{ any_line = { 5 = { equals = \"in-passwd\" } } }"]),
        ["dee"]
    );
    assert_eq!(
        find(&["{ any_line = { 11 = { equals = \"yes\" } } }"]),
        ["bob"]
    );
    assert_eq!(
        find(&["{ any_line = { 12 = { equals = \"no\" } } }"]),
        ["bob"]
    );
    // The aging of the accounts with a password, of root and system accounts too. -1 is no limit.
    let set = "5 = { equals = \"set\" }";
    for (field, bound) in [(7, 365), (9, 45)] {
        let above = format!("{{ any_line = {{ {set}, {field} = {{ int_above = {bound} }} }} }}");
        let none = format!("{{ any_line = {{ {set}, {field} = {{ equals = \"-1\" }} }} }}");
        assert_eq!(find(&[&above, &none]), ["cid", "root"]);
    }
    // The home folder: its owner and mode. An absent home has a condition of its own, and one that
    // the helper cannot read is never clean. The shell of the stock account sync is no login shell.
    let login = format!("1 = {{ not_in = [\"sync\", \"shutdown\", \"halt\"] }}, {nologin}");
    let owner = format!("{{ any_line = {{ {login}, 15 = {{ equals = \"no\" }} }} }}");
    let mode = format!(
        "{{ any_line = {{ {login}, 15 = {{ not_equals = \"-\" }}, 13 = {{ mode_exceeds = \"0750\" }} }} }}"
    );
    assert_eq!(find(&[&owner]), ["cid"]);
    assert_eq!(find(&[&mode]), ["bob"]);
    let unreadable = format!("{{ any_line = {{ {login}, 13 = {{ equals = \"unreadable\" }} }} }}");
    assert_eq!(find(&[&unreadable]), ["eve"]);
    let missing =
        format!("{{ any_line = {{ {nologin}, 13 = {{ in = [\"absent\", \"unreadable\"] }} }} }}");
    assert_eq!(find(&[&missing]), ["dee", "eve"]);

    let root_path = [
        "{ any_line = { 2 = { equals = \"relative\" } } }",
        "{ any_line = { 2 = { in = [\"directory\", \"absent\"] }, 3 = { mode_exceeds = \"0755\" } } }",
        "{ any_line = { 2 = { in = [\"directory\", \"absent\"] }, 4 = { owner_not = \"root\" } } }",
    ];
    let value = "/bin directory 0755 root root\n/gone absent 0755 root root\n/tmp/x absent 1777 root root\n. relative - - -\n\
                 /tmp directory 1777 root root\n/opt/x directory 0755 ann ann";
    assert_eq!(
        found(Fact::RootPath, value, &root_path),
        [".", "/opt/x", "/tmp", "/tmp/x"]
    );
    let clean = "/bin directory 0755 root root\n/gone absent 0755 root root";
    assert!(found(Fact::RootPath, clean, &root_path).is_empty());

    let groups = "root 0 -\nshadow 42 ann\nusers 100 -\nstaff 100 bob";
    let shadow = "{ any_line = { 1 = { equals = \"shadow\" }, 3 = { not_equals = \"-\" } } }";
    assert_eq!(found(Fact::Groups, groups, &[shadow]), ["shadow"]);
    assert_eq!(
        found(Fact::Groups, groups, &["{ duplicate_field = 2 }"]),
        ["100"]
    );

    let umask =
        "{ any_line = { 1 = { equals = \"umask_root\" }, 2 = { not_in = [\"027\", \"077\"] } } }";
    let tmout = [
        "{ any_line = { 1 = { equals = \"tmout\" }, 2 = { in = [\"unset\", \"0\", \"other\"] } } }",
        "{ any_line = { 1 = { equals = \"tmout\" }, 3 = { equals = \"not-readonly\" } } }",
    ];
    let above = "{ any_line = { 1 = { equals = \"tmout\" }, 2 = { int_above = 900 } } }";
    for (umask_root, timeout, umask_finding, tmout_finding) in [
        ("027", "900 readonly", false, false),
        ("077", "600 not-readonly", false, true),
        ("022", "0 readonly", true, true),
        ("other", "901 readonly", true, true),
    ] {
        let value = format!("umask_system unset -\numask_root {umask_root} -\ntmout {timeout}");
        assert_eq!(
            !found(Fact::ShellSettings, &value, &[umask]).is_empty(),
            umask_finding,
            "{value}"
        );
        assert_eq!(
            !found(Fact::ShellSettings, &value, &[tmout[0], tmout[1], above]).is_empty(),
            tmout_finding,
            "{value}"
        );
    }
}

#[test]
fn comparison_refusals() {
    for text in [
        "\"enabled\"",
        "{}",
        "{ equals = \"a\", in = [\"a\"] }",
        "{ matches = \"a\" }",
        "{ equals = 1 }",
        "{ in = [] }",
        "{ in = \"a\" }",
        "{ in = [1] }",
        "{ int_below = \"5\" }",
        "{ mode_exceeds = \"644\" }",
        "{ mode_exceeds = 644 }",
        "{ not_empty = false }",
        "{ support_ended = false }",
        "{ support_ended = \"debian 13\" }",
        "{ any_line = { 1 = { support_ended = true } } }",
        "{ duplicate_field = 0 }",
        "{ any_line = {} }",
        "{ any_line = { 0 = { equals = \"a\" } } }",
        "{ any_line = { x = { equals = \"a\" } } }",
        "{ any_line = { 01 = { equals = \"a\" } } }",
        "{ any_line = { 1 = { equals = \"a\" }, 01 = { equals = \"b\" } } }",
        "{ any_line = { 1 = { any_line = { 1 = { equals = \"a\" } } } } }",
        "{ no_line = { 1 = { no_line = { 1 = { equals = \"a\" } } } } }",
        "{ any_line = { 1 = { duplicate_field = 1 } } }",
        "{ no_line = { 1 = \"a\" } }",
        // The list form of a field.
        "{ any_line = { 1 = [] } }",
        "{ no_line = { 1 = [] } }",
        "{ any_line = { 1 = [\"a\"] } }",
        "{ any_line = { 1 = [{ equals = \"a\" }, { any_line = { 1 = { equals = \"a\" } } }] } }",
        "{ any_line = { 1 = [[{ equals = \"a\" }]] } }",
        "[{ equals = \"a\" }]",
        "{ word_int_above = 5 }",
        "{ word_int_above = {} }",
        "{ word_int_above = { delay = \"5\" } }",
        "{ word_int_above = { delay = -2 } }",
        "{ word_int_above = { delay = 5, remember = 5 } }",
        "{ base_name = [\"pam_unix.so\"] }",
    ] {
        comparison_refused(text);
    }
}

#[test]
fn comparisons_fit_the_value_forms() {
    let forms = [
        Fact::SshPasswordLogin,
        Fact::AccountState,
        Fact::Listening,
        Fact::PackageVersion,
        Fact::HelperChecksum,
        Fact::Pending,
        Fact::OsRelease,
        Fact::ApproverKeys,
        Fact::SshdOption,
        Fact::SshdMatchKeywords,
        Fact::ListeningPorts,
        Fact::FirewallInput,
        Fact::SeawallTables,
        Fact::Unit,
        Fact::ActiveUnits,
        Fact::FileMeta,
        Fact::GlobMeta,
        Fact::ConfigValue,
        Fact::PamStack,
        Fact::Limits,
        Fact::Accounts,
        Fact::Groups,
        Fact::Shells,
        Fact::RootPath,
        Fact::ShellSettings,
        Fact::SudoDefaults,
        Fact::SudoRules,
        Fact::PackageVersions,
        Fact::AptSources,
    ]
    .map(|f| (f, f.value_form()));
    assert_eq!(forms.len(), Fact::ALL.len());
    // The facts that each comparison fits, of today's 29. A single word such as `enabled` is
    // also a plan id, a value of an SSH option, a keyword and a value of a configuration file,
    // values that `pending`, `sshd_option`, `sshd_match_keywords` and `config_value` can print.
    let cases: [(&str, &[Fact]); 180] = [
        (
            "{ equals = \"enabled\" }",
            &[
                Fact::SshPasswordLogin,
                Fact::Pending,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ConfigValue,
            ],
        ),
        (
            "{ not_equals = \"none\" }",
            &[
                Fact::Pending,
                Fact::ApproverKeys,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ListeningPorts,
                Fact::SeawallTables,
                Fact::ConfigValue,
                Fact::PamStack,
                Fact::Shells,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::AptSources,
            ],
        ),
        (
            "{ in = [\"absent\", \"unlocked\"] }",
            &[
                Fact::AccountState,
                Fact::Pending,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ConfigValue,
            ],
        ),
        (
            "{ not_in = [\"debian 13\"] }",
            &[Fact::OsRelease, Fact::SshdOption, Fact::ConfigValue],
        ),
        ("{ equals = \" no\" }", &[Fact::ConfigValue]),
        // `0` is also a version.
        (
            "{ not_equals = \"0\" }",
            &[
                Fact::PackageVersion,
                Fact::SshdOption,
                Fact::ConfigValue,
                Fact::Limits,
            ],
        ),
        (
            "{ in = [\"unlimited\", \"10\"] }",
            &[Fact::SshdOption, Fact::ConfigValue, Fact::Limits],
        ),
        (
            "{ equals = \"absent\" }",
            &[
                Fact::AccountState,
                Fact::Pending,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::ConfigValue,
                Fact::PamStack,
            ],
        ),
        (
            "{ int_below = 1 }",
            &[Fact::SshdOption, Fact::ConfigValue, Fact::Limits],
        ),
        (
            "{ int_above = 1 }",
            &[Fact::SshdOption, Fact::ConfigValue, Fact::Limits],
        ),
        ("{ mode_exceeds = \"0644\" }", &[Fact::ConfigValue]),
        ("{ owner_not = \"root\" }", &[]),
        ("{ group_not_in = [\"root\"] }", &[]),
        ("{ word_missing = \"a\" }", &[Fact::ConfigValue]),
        ("{ word_present = \"a\" }", &[Fact::ConfigValue]),
        // A text that is not one word can never be in the value split on blanks and commas.
        ("{ word_missing = \"\" }", &[]),
        ("{ word_present = \"a b\" }", &[]),
        ("{ word_present = \"a,b\" }", &[]),
        (
            "{ list_has_any = [\"a\"] }",
            &[Fact::SshdOption, Fact::ConfigValue],
        ),
        (
            "{ list_has_any = [\"a b\", \"LC_*\"] }",
            &[Fact::SshdOption, Fact::ConfigValue],
        ),
        // A word that can never be an element of the value split on commas and line feeds.
        ("{ list_has_any = [\"\"] }", &[]),
        ("{ list_has_any = [\"a\", \"\"] }", &[]),
        ("{ list_has_any = [\"a,b\"] }", &[]),
        ("{ list_has_any = [\"a\\nb\"] }", &[]),
        ("{ list_has_any = [\" a\"] }", &[]),
        ("{ list_has_any = [\"a\\t\"] }", &[]),
        ("{ list_has_any = [\"a\u{00a0}\"] }", &[]),
        // The text of a line comparison must be a line that the form can print.
        (
            "{ has_line = \"p1\" }",
            &[Fact::Pending, Fact::SshdOption, Fact::SshdMatchKeywords],
        ),
        (
            "{ lacks_line = \"p1\" }",
            &[Fact::Pending, Fact::SshdOption, Fact::SshdMatchKeywords],
        ),
        (
            "{ has_line = \"none\" }",
            &[
                Fact::Pending,
                Fact::ApproverKeys,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ListeningPorts,
                Fact::SeawallTables,
                Fact::PamStack,
                Fact::Shells,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::AptSources,
            ],
        ),
        ("{ has_line = \"plan 1\" }", &[Fact::SshdOption]),
        ("{ lacks_line = \"plan 1\" }", &[Fact::SshdOption]),
        // A text of two lines can never equal one line.
        ("{ has_line = \"p1\\np2\" }", &[]),
        ("{ lacks_line = \"p1\\np2\" }", &[]),
        ("{ has_line = \"a\\nb\" }", &[]),
        ("{ lacks_line = \"a\\nb\" }", &[]),
        // A line of sshd_match_keywords has one field, a keyword.
        (
            "{ any_line = { 1 = { equals = \"banner\" } } }",
            &[
                Fact::SshdMatchKeywords,
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ no_line = { 1 = { not_in = [\"banner\", \"port\"] } } }",
            &[
                Fact::SshdMatchKeywords,
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        // The control, the module and the arguments of a PAM rule can be any word, and a value of
        // a configuration file any line.
        (
            "{ any_line = { 2 = { equals = \"banner\" } } }",
            &[
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 1 = { equals = \"banner\" }, 2 = { equals = \"port\" } } }",
            &[Fact::SudoDefaults, Fact::PackageVersions],
        ),
        ("{ any_line = { 1 = { int_above = 1 } } }", &[]),
        (
            "{ any_line = { 1 = { in = [\"banner\", \"Port\"] } } }",
            &[Fact::Accounts, Fact::Groups, Fact::RootPath],
        ),
        ("{ no_line = { 1 = { equals = \"banner\\nport\" } } }", &[]),
        (
            "{ not_empty = true }",
            &[
                Fact::Pending,
                Fact::ApproverKeys,
                Fact::SshdMatchKeywords,
                Fact::ListeningPorts,
                Fact::SeawallTables,
                Fact::PamStack,
                Fact::Shells,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::AptSources,
            ],
        ),
        (
            "{ any_line = { 1 = { equals = \"a\" } } }",
            &[
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ no_line = { 1 = { equals = \"a\" } } }",
            &[
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        // Each field number must exist, and each field must be able to have the word.
        (
            "{ any_line = { 1 = { equals = \"tcp\" } } }",
            &[
                Fact::SshdMatchKeywords,
                Fact::ListeningPorts,
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 1 = { equals = \"ufw\" } } }",
            &[
                Fact::SshdMatchKeywords,
                Fact::FirewallInput,
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ no_line = { 2 = { equals = \"loaded\" } } }",
            &[
                Fact::SeawallTables,
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ no_line = { 1 = { equals = \"seawall-p1\" } } }",
            &[
                Fact::SeawallTables,
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 2 = { equals = \"gone\" } } }",
            &[
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 3 = { equals = \"non-local\" }, 5 = { equals = \"no\" } } }",
            &[Fact::ListeningPorts, Fact::PackageVersions],
        ),
        (
            "{ any_line = { 4 = { not_in = [\"ssh.service\", \"-\"] } } }",
            &[
                Fact::ListeningPorts,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::PamStack,
                Fact::Accounts,
                Fact::RootPath,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        // Field 4 of active_units is a sub-state, which can be any lower-case word.
        (
            "{ any_line = { 4 = { not_in = [\"ssh\"] } } }",
            &[
                Fact::ActiveUnits,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::PamStack,
                Fact::Accounts,
                Fact::RootPath,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        (
            "{ any_line = { 4 = { equals = \"no\" } } }",
            &[
                Fact::FirewallInput,
                Fact::ActiveUnits,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::PamStack,
                Fact::Accounts,
                Fact::RootPath,
                Fact::FileMeta,
                Fact::GlobMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        (
            "{ any_line = { 5 = { equals = \"maybe\" } } }",
            &[Fact::RootPath, Fact::GlobMeta, Fact::PackageVersions],
        ),
        ("{ any_line = { 6 = { equals = \"no\" } } }", &[]),
        (
            "{ any_line = { 2 = { int_below = 1024 } } }",
            &[
                Fact::ListeningPorts,
                Fact::Accounts,
                Fact::Groups,
                Fact::ShellSettings,
                Fact::SudoDefaults,
            ],
        ),
        (
            "{ any_line = { 2 = { int_above = 1024 } } }",
            &[
                Fact::ListeningPorts,
                Fact::Accounts,
                Fact::Groups,
                Fact::ShellSettings,
                Fact::SudoDefaults,
            ],
        ),
        // No port is below 1 or above 65535.
        (
            "{ any_line = { 2 = { int_below = 1 } } }",
            &[
                Fact::Accounts,
                Fact::Groups,
                Fact::ShellSettings,
                Fact::SudoDefaults,
            ],
        ),
        (
            "{ any_line = { 2 = { int_above = 65535 } } }",
            &[
                Fact::Accounts,
                Fact::Groups,
                Fact::ShellSettings,
                Fact::SudoDefaults,
            ],
        ),
        ("{ any_line = { 1 = { int_below = 1024 } } }", &[]),
        (
            "{ has_line = \"seawall-p1 missing\" }",
            &[Fact::SshdOption, Fact::SeawallTables],
        ),
        (
            "{ has_line = \"tcp 22 non-local ssh.service no\" }",
            &[Fact::SshdOption, Fact::ListeningPorts],
        ),
        ("{ has_line = \"ufw drop yes yes\" }", &[Fact::SshdOption]),
        (
            "{ has_line = \"/bin link 0777 root root\" }",
            &[Fact::SshdOption, Fact::GlobMeta],
        ),
        // A rule of a PAM stack has four fields, and the last one is its arguments.
        (
            "{ has_line = \"auth required pam_unix.so -\" }",
            &[Fact::SshdOption, Fact::PamStack],
        ),
        (
            "{ lacks_line = \"auth required pam_unix.so\" }",
            &[Fact::SshdOption],
        ),
        (
            "{ any_line = { 1 = { equals = \"auth\" }, 3 = { equals = \"pam_unix.so\" } } }",
            &[Fact::PamStack, Fact::Groups, Fact::PackageVersions],
        ),
        (
            "{ any_line = { 1 = { equals = \"AUTH\" } } }",
            &[Fact::Accounts, Fact::Groups, Fact::RootPath],
        ),
        ("{ any_line = { 3 = { equals = \"pam unix.so\" } } }", &[]),
        (
            "{ no_line = { 1 = { equals = \"auth\" }, 4 = { word_present = \"nullok\" } } }",
            &[Fact::PamStack],
        ),
        (
            "{ any_line = { 4 = { word_missing = \"yescrypt\" } } }",
            &[Fact::PamStack],
        ),
        (
            "{ any_line = { 4 = [{ word_missing = \"yescrypt\" }, { word_missing = \"sha512\" }] } }",
            &[Fact::PamStack],
        ),
        (
            "{ any_line = { 4 = [{ word_missing = \"yescrypt\" }, { equals = \"a b\" }] } }",
            &[],
        ),
        (
            "{ no_line = { 4 = { word_int_above = { remember = -1 } } } }",
            &[Fact::PamStack],
        ),
        // A misspelled name, a flag, a group and another field.
        (
            "{ no_line = { 4 = { word_int_above = { dealy = 1 } } } }",
            &[],
        ),
        (
            "{ no_line = { 4 = { word_int_above = { nullok = 1 } } } }",
            &[],
        ),
        (
            "{ no_line = { 4 = { word_int_above = { group = 1 } } } }",
            &[],
        ),
        (
            "{ no_line = { 3 = { word_int_above = { delay = 1 } } } }",
            &[],
        ),
        ("{ word_int_above = { delay = 1 } }", &[]),
        (
            "{ any_line = { 3 = { base_name = \"pam_unix.so\" } } }",
            &[Fact::PamStack],
        ),
        // The control of a rule, a path, two words and no word.
        ("{ any_line = { 2 = { base_name = \"required\" } } }", &[]),
        (
            "{ any_line = { 3 = { base_name = \"a/pam_unix.so\" } } }",
            &[],
        ),
        (
            "{ any_line = { 3 = { base_name = \"pam_unix.so -\" } } }",
            &[],
        ),
        ("{ any_line = { 3 = { base_name = \"\" } } }", &[]),
        ("{ base_name = \"pam_unix.so\" }", &[]),
        (
            "{ any_line = { 4 = { list_has_any = [\"md5\", \"sha256\"] } } }",
            &[Fact::PamStack],
        ),
        // A misspelled flag, a number argument and another field.
        (
            "{ any_line = { 4 = { list_has_any = [\"md5\", \"sha265\"] } } }",
            &[],
        ),
        (
            "{ any_line = { 4 = { list_has_any = [\"remember\"] } } }",
            &[],
        ),
        ("{ any_line = { 3 = { list_has_any = [\"md5\"] } } }", &[]),
        ("{ any_line = { 4 = { word_present = \"a,b\" } } }", &[]),
        ("{ any_line = { 4 = { word_present = \"\" } } }", &[]),
        ("{ any_line = { 3 = { word_present = \"a\" } } }", &[]),
        (
            "{ any_line = { 5 = { equals = \"pam_unix.so\" } } }",
            &[Fact::RootPath, Fact::GlobMeta, Fact::PackageVersions],
        ),
        (
            "{ lacks_line = \"/bin/bash\" }",
            &[Fact::SshdOption, Fact::Shells],
        ),
        (
            "{ has_line = \"wheel 10 ann,bob\" }",
            &[Fact::SshdOption, Fact::Groups],
        ),
        (
            "{ has_line = \"/bin absent 0755 root root\" }",
            &[Fact::SshdOption, Fact::RootPath],
        ),
        // The value of shell_settings is always three lines, so one line is no value of it.
        (
            "{ has_line = \"tmout unset not-readonly\" }",
            &[Fact::SshdOption],
        ),
        ("{ lacks_line = \"umask_root 027 -\" }", &[Fact::SshdOption]),
        (
            "{ any_line = { 6 = { int_above = 1 } } }",
            &[Fact::Accounts],
        ),
        (
            "{ any_line = { 7 = { equals = \"-1\" } } }",
            &[Fact::Accounts],
        ),
        ("{ any_line = { 7 = { int_below = -1 } } }", &[]),
        (
            "{ any_line = { 15 = { equals = \"no\" } } }",
            &[Fact::Accounts],
        ),
        ("{ any_line = { 16 = { equals = \"no\" } } }", &[]),
        (
            "{ any_line = { 5 = { equals = \"unlocked\" } } }",
            &[Fact::RootPath, Fact::GlobMeta, Fact::PackageVersions],
        ),
        (
            "{ any_line = { 13 = { mode_exceeds = \"0750\" } } }",
            &[Fact::Accounts],
        ),
        (
            "{ any_line = { 13 = { in = [\"absent\", \"unreadable\"] } } }",
            &[Fact::Accounts],
        ),
        (
            "{ any_line = { 3 = { mode_exceeds = \"0755\" } } }",
            &[Fact::RootPath, Fact::GlobMeta],
        ),
        (
            "{ any_line = { 4 = { owner_not = \"root\" } } }",
            &[Fact::RootPath, Fact::FileMeta, Fact::GlobMeta],
        ),
        ("{ any_line = { 4 = { owner_not = \"a b\" } } }", &[]),
        (
            "{ any_line = { 5 = { group_not_in = [\"root\", \"staff\"] } } }",
            &[Fact::RootPath, Fact::GlobMeta],
        ),
        (
            "{ any_line = { 2 = { equals = \"link\" } } }",
            &[
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::GlobMeta,
                Fact::PackageVersions,
            ],
        ),
        ("{ any_line = { 1 = { mode_exceeds = \"0600\" } } }", &[]),
        ("{ any_line = { 4 = { mode_exceeds = \"0600\" } } }", &[]),
        ("{ any_line = { 1 = { owner_not = \"root\" } } }", &[]),
        (
            "{ any_line = { 2 = { not_in = [\"027\", \"0\", \"unset\"] } } }",
            &[
                Fact::PamStack,
                Fact::ShellSettings,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 2 = { equals = \"0027\" } } }",
            &[
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::FileMeta,
                Fact::PackageVersions,
            ],
        ),
        // The mode, the owner and the group of file_meta, one field before those of glob_meta.
        (
            "{ any_line = { 2 = { mode_exceeds = \"0640\" } } }",
            &[Fact::FileMeta],
        ),
        (
            "{ any_line = { 3 = { owner_not = \"root\" } } }",
            &[Fact::FileMeta],
        ),
        (
            "{ any_line = { 4 = { group_not_in = [\"root\"] } } }",
            &[Fact::RootPath, Fact::FileMeta, Fact::GlobMeta],
        ),
        (
            "{ any_line = { 5 = { owner_not = \"root\" } } }",
            &[Fact::RootPath, Fact::GlobMeta],
        ),
        // Only the lines of accounts and groups can repeat a field.
        ("{ duplicate_field = 1 }", &[Fact::Accounts, Fact::Groups]),
        ("{ duplicate_field = 3 }", &[Fact::Accounts, Fact::Groups]),
        ("{ duplicate_field = 15 }", &[Fact::Accounts]),
        ("{ duplicate_field = 16 }", &[]),
        // A line of sudo_defaults is a setting, and one of sudo_rules a command of a rule.
        (
            "{ has_line = \"use_pty - all\" }",
            &[Fact::SshdOption, Fact::SudoDefaults],
        ),
        ("{ lacks_line = \"use_pty set\" }", &[Fact::SshdOption]),
        (
            "{ has_line = \"/etc/sudoers root ALL - ALL\" }",
            &[Fact::SshdOption, Fact::SudoRules],
        ),
        (
            "{ any_line = { 1 = { equals = \"!use_pty\" } } }",
            &[
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
            ],
        ),
        (
            "{ any_line = { 1 = { equals = \"/etc/sudoers\" } } }",
            &[
                Fact::GlobMeta,
                Fact::Accounts,
                Fact::Groups,
                Fact::Shells,
                Fact::RootPath,
                Fact::SudoRules,
                Fact::GlobMeta,
            ],
        ),
        (
            "{ any_line = { 1 = { equals = \"/etc/sudoers.d/a.b\" } } }",
            &[
                Fact::Accounts,
                Fact::Groups,
                Fact::Shells,
                Fact::RootPath,
                Fact::GlobMeta,
            ],
        ),
        (
            "{ any_line = { 3 = { equals = \"all\" } } }",
            &[
                Fact::FileMeta,
                Fact::PamStack,
                Fact::Groups,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::FileMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        (
            "{ any_line = { 5 = { equals = \"ALL\" } } }",
            &[
                Fact::RootPath,
                Fact::SudoRules,
                Fact::GlobMeta,
                Fact::PackageVersions,
            ],
        ),
        // The timeout of a sudo time stamp can be negative, and no other field 2 is below 0.
        (
            "{ any_line = { 2 = { int_below = -1 } } }",
            &[Fact::SudoDefaults],
        ),
        // A word that is no tag can never be in field 4 of a sudo rule.
        (
            "{ any_line = { 4 = { word_present = \"NOPASSWD\" } } }",
            &[Fact::PamStack, Fact::SudoRules],
        ),
        (
            "{ any_line = { 4 = { word_present = \"!authenticate\" } } }",
            &[Fact::PamStack],
        ),
        ("{ version_below = \"1.0-1\" }", &[Fact::PackageVersion]),
        ("{ version_below = \"not a version\" }", &[]),
        ("{ support_ended = true }", &[Fact::OsRelease]),
        (
            "{ equals = \"maybe\" }",
            &[
                Fact::Pending,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ConfigValue,
            ],
        ),
        (
            "{ equals = \"not-installed\" }",
            &[
                Fact::PackageVersion,
                Fact::Pending,
                Fact::SshdOption,
                Fact::ConfigValue,
            ],
        ),
        (
            "{ equals = \"not-found\" }",
            &[
                Fact::Pending,
                Fact::SshdOption,
                Fact::Unit,
                Fact::ConfigValue,
            ],
        ),
        // Two words of this kind are also a distribution and a value of an SSH option.
        (
            "{ in = [\"enabled active\", \"- active\"] }",
            &[
                Fact::OsRelease,
                Fact::SshdOption,
                Fact::Unit,
                Fact::ConfigValue,
            ],
        ),
        (
            "{ equals = \"enabled actve\" }",
            &[Fact::OsRelease, Fact::SshdOption, Fact::ConfigValue],
        ),
        (
            "{ has_line = \"a.service simple active running 0\" }",
            &[Fact::SshdOption, Fact::ActiveUnits],
        ),
        (
            "{ lacks_line = \"a.service simple active running 0\" }",
            &[Fact::SshdOption, Fact::ActiveUnits],
        ),
        ("{ has_line = \"a.service\" }", &[Fact::SshdOption]),
        // Field 2 of unit is its active state, field 2 of active_units the service type.
        (
            "{ any_line = { 2 = { equals = \"active\" } } }",
            &[
                Fact::Unit,
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ no_line = { 2 = { not_equals = \"active\" } } }",
            &[
                Fact::Unit,
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 1 = { in = [\"enabled\", \"static\"] }, 2 = { equals = \"active\" } } }",
            &[Fact::Unit, Fact::SudoDefaults, Fact::PackageVersions],
        ),
        (
            "{ any_line = { 2 = { equals = \"actve\" } } }",
            &[
                Fact::PamStack,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
            ],
        ),
        // Each word is also a keyword.
        (
            "{ any_line = { 1 = { in = [\"enabled\", \"enabeld\"] } } }",
            &[
                Fact::SshdMatchKeywords,
                Fact::Accounts,
                Fact::Groups,
                Fact::RootPath,
                Fact::SudoDefaults,
                Fact::PackageVersions,
            ],
        ),
        (
            "{ any_line = { 3 = { equals = \"active\" } } }",
            &[
                Fact::ActiveUnits,
                Fact::FileMeta,
                Fact::PamStack,
                Fact::Groups,
                Fact::SudoRules,
                Fact::FileMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        (
            "{ any_line = { 3 = { equals = \"failed\" } } }",
            &[
                Fact::ActiveUnits,
                Fact::FileMeta,
                Fact::PamStack,
                Fact::Groups,
                Fact::SudoRules,
                Fact::FileMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        (
            "{ no_line = { 3 = { not_in = [\"active\", \"activating\"] } } }",
            &[
                Fact::ActiveUnits,
                Fact::FileMeta,
                Fact::PamStack,
                Fact::Groups,
                Fact::SudoRules,
                Fact::FileMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        // The fact lists no inactive service.
        (
            "{ any_line = { 3 = { equals = \"inactive\" } } }",
            &[
                Fact::PamStack,
                Fact::Groups,
                Fact::SudoRules,
                Fact::FileMeta,
                Fact::PackageVersions,
                Fact::AptSources,
            ],
        ),
        (
            "{ any_line = { 5 = { int_above = 0 } } }",
            &[Fact::ActiveUnits],
        ),
        (
            "{ any_line = { 5 = { int_below = 9 } } }",
            &[Fact::ActiveUnits],
        ),
        // The edges of the bound: the field has a value on both sides of it.
        (
            "{ any_line = { 5 = { int_below = 1 } } }",
            &[Fact::ActiveUnits],
        ),
        ("{ any_line = { 5 = { int_below = 0 } } }", &[]),
        ("{ no_line = { 5 = { int_below = 0 } } }", &[]),
        ("{ any_line = { 5 = { int_below = -1 } } }", &[]),
        (
            "{ any_line = { 5 = { int_below = 4294967295 } } }",
            &[Fact::ActiveUnits],
        ),
        ("{ any_line = { 5 = { int_below = 4294967296 } } }", &[]),
        ("{ no_line = { 5 = { int_above = -1 } } }", &[]),
        (
            "{ any_line = { 5 = { int_above = 4294967294 } } }",
            &[Fact::ActiveUnits],
        ),
        ("{ any_line = { 5 = { int_above = 4294967295 } } }", &[]),
        (
            "{ any_line = { 5 = { int_above = 9223372036854775807 } } }",
            &[],
        ),
        ("{ any_line = { 4 = { int_above = 0 } } }", &[]),
        (
            "{ any_line = { 6 = { int_above = 0 } } }",
            &[Fact::Accounts],
        ),
        // The state of a package, and the type and the URI of a package source.
        (
            "{ any_line = { 6 = { not_equals = \"installed\" } } }",
            &[Fact::PackageVersions],
        ),
        ("{ any_line = { 6 = { equals = \"config-files\" } } }", &[]),
        (
            "{ any_line = { 1 = { equals = \"deb\" }, 2 = { equals = \"http://***@h.example/***\" } } }",
            &[Fact::SudoDefaults, Fact::PackageVersions, Fact::AptSources],
        ),
        (
            "{ any_line = { 1 = { equals = \"deb\" }, 2 = { equals = \"http://u:p@h.example/d\" } } }",
            &[Fact::SudoDefaults, Fact::PackageVersions],
        ),
        (
            "{ has_line = \"bash arm64 5.2.15-2+b10 bash 5.2.15-2 installed\" }",
            &[Fact::SshdOption, Fact::PackageVersions],
        ),
        (
            "{ lacks_line = \"deb http://h.example/*** trixie main,contrib\" }",
            &[Fact::SshdOption, Fact::AptSources],
        ),
        // One field that does not fit refuses the table.
        (
            "{ any_line = { 3 = { equals = \"active\" }, 6 = { equals = \"active\" } } }",
            &[],
        ),
        ("{ any_line = { 2 = { word_present = \"active\" } } }", &[]),
        ("{ any_line = { 2 = { not_empty = true } } }", &[]),
    ];
    for (text, fits) in cases {
        let c = comparison(text);
        for (fact, form) in forms {
            assert_eq!(
                c.fits(form),
                fits.contains(&fact),
                "{text} on {}",
                fact.name()
            );
        }
    }
}

/// The field comparisons on the facts of sudo, in `any_line` and `no_line` alike.
#[test]
fn field_comparisons_fit_the_sudo_facts() {
    let defaults: &[&str] = &[
        r#"1 = { equals = "use_pty" }, 3 = { equals = "all" }"#,
        r#"1 = { equals = "!authenticate" }"#,
        r#"1 = { equals = "timestamp_timeout" }, 2 = { int_above = 15 }"#,
        r#"1 = { equals = "timestamp_timeout" }, 2 = { int_below = 0 }"#,
        r#"1 = { equals = "logfile" }, 2 = { not_equals = "-" }, 3 = { equals = "all" }"#,
        r#"1 = { equals = "use_pty" }, 3 = { not_in = ["user", "host", "runas", "command"] }"#,
    ];
    let rules: &[&str] = &[
        r#"4 = { word_present = "NOPASSWD" }"#,
        r#"4 = { word_missing = "NOEXEC" }"#,
        r#"5 = { equals = "ALL" }, 2 = { not_in = ["%sudo", "%admin", "root"] }"#,
        r#"1 = { equals = "/etc/sudoers.d/90-cloud-init-users" }"#,
        r#"1 = { equals = "/etc/sudoers.d/seawall" }"#,
        r#"3 = { in = ["ALL", "ALL:ALL", "()"] }"#,
    ];
    let neither: &[&str] = &[
        // A word that is misspelled, or that the field never prints.
        r#"1 = { equals = "Use_pty" }"#,
        r#"1 = { equals = "use_pty" }, 3 = { equals = "global" }"#,
        r#"4 = { word_present = "NOPASWD" }"#,
        r#"4 = { word_present = "!authenticate" }"#,
        r#"4 = { word_present = "NOEXEC,NOPASSWD" }"#,
        r#"5 = { equals = "all" }"#,
        r#"5 = { in = ["ALL", "bin/ls"] }"#,
        // A field that no line has, and a comparison that cannot read the field.
        r#"6 = { equals = "ALL" }"#,
        r#"1 = { word_present = "NOPASSWD" }"#,
        r#"1 = { int_above = 15 }"#,
        r#"5 = { int_above = 15 }"#,
        r#"2 = { list_has_any = ["root"] }"#,
        r#"2 = { mode_exceeds = "0644" }"#,
        // One field that does not fit refuses the whole table.
        r#"1 = { equals = "use_pty" }, 3 = { equals = "ALL:ALL:ALL" }"#,
    ];
    for (tables, fact) in [
        (defaults, Some(Fact::SudoDefaults)),
        (rules, Some(Fact::SudoRules)),
        (neither, None),
    ] {
        for table in tables {
            for name in ["any_line", "no_line"] {
                let c = comparison(&format!("{{ {name} = {{ {table} }} }}"));
                for form in [Fact::SudoDefaults, Fact::SudoRules] {
                    assert_eq!(
                        c.fits(form.value_form()),
                        Some(form) == fact,
                        "{name} {table} on {}",
                        form.name()
                    );
                }
            }
        }
    }
}

/// The readings of the sudo facts that a check needs.
#[test]
fn field_comparisons_read_the_sudo_facts() {
    let rules = "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers.d/10-a guest ALL NOPASSWD ALL\n/etc/sudoers.d/10-a guest () NOEXEC,NOPASSWD /bin/ls";
    let c = comparison(r#"{ any_line = { 4 = { word_present = "NOPASSWD" } } }"#);
    assert_eq!(c.evaluate("sudo_rules", rules, TODAY).unwrap().len(), 2);
    let c = comparison(r#"{ no_line = { 1 = { equals = "use_pty" }, 3 = { equals = "all" } } }"#);
    assert_eq!(
        c.evaluate("sudo_defaults", "use_pty - user", TODAY)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        c.evaluate("sudo_defaults", "env_reset - all\nuse_pty - all", TODAY),
        Ok(Vec::new())
    );
    // The number of one setting, next to settings whose field 2 is no number.
    let c = comparison(
        r#"{ any_line = { 1 = { equals = "timestamp_timeout" }, 2 = { int_above = 15 } } }"#,
    );
    let settings = |timeout: &str| {
        format!("env_reset - all\nsecure_path set all\ntimestamp_timeout {timeout} all")
    };
    assert_eq!(
        c.evaluate("sudo_defaults", &settings("60"), TODAY),
        Ok(vec![item(
            "timestamp_timeout",
            &["timestamp_timeout", "60", "all"]
        )])
    );
    assert_eq!(
        c.evaluate("sudo_defaults", &settings("15"), TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("sudo_defaults", "env_reset - all\nuse_pty - all", TODAY),
        Ok(Vec::new())
    );
    // A timeout that is no number is never clean.
    assert_eq!(
        c.evaluate("sudo_defaults", &settings("set"), TODAY),
        Err(Unexpected::Value)
    );
}

/// Two package sources of one type are two items with their own keys, so an exception for one does
/// not cover the other. So are two architectures of one package.
#[test]
fn an_item_of_apt_sources_and_package_versions_has_its_own_key() {
    let read = |fact: &str, table: &str, unset: &str| {
        let any_line = format!("finding_when = {{ any_line = {table} }}");
        format!("{{ fact = \"{fact}\", {any_line}{unset} }}")
    };
    let sources = read(
        "apt_sources",
        "{ 1 = { equals = \"deb\" } }",
        ", unset_is = \"clean\"",
    );
    let packages = read(
        "package_versions",
        "{ 6 = { not_equals = \"installed\" } }",
        "",
    );
    let first = "deb http://a.example/*** trixie main";
    let second = "deb http://b.example/*** ./ -";
    let keys = |read: &str, fact: Fact, value: &str| {
        let library = Library::parse_area("ssh", &ssh_check("a-check", "", &[read])).unwrap();
        let check = library.check("a-check").unwrap();
        let evaluation = evaluate(
            check,
            Some("debian 13"),
            &[(key(fact, &[]), complete(value))],
            &[],
        );
        let keys: Vec<String> = evaluation.items.iter().map(|i| i.key.clone()).collect();
        for key in &keys {
            assert!(check.can_have_item(Some(key)), "{key}");
        }
        for other in [
            "deb",
            "none",
            "",
            ":amd64",
            "libc6:",
            "libc6",
            "libc6:a b",
            "Libc6:amd64",
            &format!("{first}\n{second}"),
        ] {
            assert!(!check.can_have_item(Some(other)), "{other:?}");
        }
        keys
    };
    let value = format!("{first}\n{second}\ndeb-src http://a.example/*** trixie main");
    assert_eq!(keys(&sources, Fact::AptSources, &value), [first, second]);
    assert_eq!(keys(&sources, Fact::AptSources, "none"), [""; 0]);
    // Two sources that print the same line are one item.
    let value = format!("{first}\n{second}\n{first}");
    assert_eq!(keys(&sources, Fact::AptSources, &value), [first, second]);
    let value = "aa amd64 1 aa 1 installed\nbb - - bb - half-installed\n\
                 libc6 amd64 2.41-12 glibc 2.41-12 unpacked\n\
                 libc6 arm64 2.41-12 glibc 2.41-12 half-configured";
    assert_eq!(
        keys(&packages, Fact::PackageVersions, value),
        ["bb:-", "libc6:amd64", "libc6:arm64"]
    );
}

/// Two rules of one file are two items with their own keys, so an exception for one does not cover
/// the other.
#[test]
fn an_item_of_sudo_rules_has_the_whole_line_as_its_key() {
    let read = |fact: &str, table: &str| {
        format!(
            "{{ fact = \"{fact}\", finding_when = {{ any_line = {table} }}, unset_is = \"clean\" }}"
        )
    };
    let nopasswd = read("sudo_rules", "{ 4 = { word_present = \"NOPASSWD\" } }");
    let library = Library::parse_area("ssh", &ssh_check("a-check", "", &[&nopasswd])).unwrap();
    let check = library.check("a-check").unwrap();
    let first = "/etc/sudoers.d/90-cloud-init-users debian ALL NOPASSWD ALL";
    let second = "/etc/sudoers.d/90-cloud-init-users guest ALL NOPASSWD ALL";
    let keys = |outcome: ReadOutcome| {
        let evaluation = evaluate(
            check,
            Some("debian 13"),
            &[(key(Fact::SudoRules, &[]), outcome)],
            &[],
        );
        assert_eq!(evaluation.state, State::Finding);
        evaluation
            .items
            .iter()
            .map(|i| {
                assert_eq!(i.fields.join(" "), i.key);
                i.key.clone()
            })
            .collect::<Vec<_>>()
    };
    let both = keys(complete(&format!("{first}\n{second}")));
    assert_eq!(both, [first, second]);
    // A partial value too: its last line can be cut.
    let partial = ReadOutcome::Partial {
        value: format!("{first}\n{second}\n/etc/sud"),
        reason: "deadline".to_string(),
    };
    assert!(!Fact::SudoRules.can_print("/etc/sud"));
    assert_eq!(keys(partial), [first, second]);
    let line = |items: &[String]| CheckLine {
        check: "a-check".to_string(),
        state: State::Finding,
        reason: None,
        items: items.to_vec(),
        requirement: None,
    };
    let mut covers = Covers::default();
    covers.insert(
        "a-check",
        Cover {
            all: false,
            items: [first.to_string()].into(),
        },
    );
    assert!(counts_as_accepted(
        &line(&both[..1]),
        &BTreeMap::new(),
        &covers
    ));
    assert!(!counts_as_accepted(&line(&both), &BTreeMap::new(), &covers));
    // An item can be any one line of the fact, and nothing else.
    for (item, can) in [
        (Some(first), true),
        (Some("/etc/sudoers root ALL - ALL"), true),
        (Some("/etc/sudoers.d/90-cloud-init-users"), false),
        (Some("none"), false),
        (
            Some("/etc/sudoers root ALL - ALL\n/etc/sudoers bob ALL - ALL"),
            false,
        ),
        (Some(""), false),
    ] {
        assert_eq!(check.can_have_item(item), can, "{item:?}");
    }
    // An item of `sudo_defaults` has the setting, field 1, as its key.
    let settings = read("sudo_defaults", "{ 1 = { equals = \"!authenticate\" } }");
    let library = Library::parse_area("ssh", &ssh_check("b-check", "", &[&settings])).unwrap();
    let evaluation = evaluate(
        library.check("b-check").unwrap(),
        Some("debian 13"),
        &[(
            key(Fact::SudoDefaults, &[]),
            complete("!authenticate - user\nuse_pty - all"),
        )],
        &[],
    );
    assert_eq!(
        evaluation.items,
        [item("!authenticate", &["!authenticate", "-", "user"])]
    );
}

/// An unset value that is a finding on one release only: the state follows the release, and
/// `fix_plan` takes the item of the finding.
#[test]
fn an_unset_value_can_be_a_finding_on_one_release_only() {
    let check = |by_distribution: &str| {
        let read = format!(
            "{{ fact = \"sudo_rules\", finding_when = {{ any_line = {{ 4 = {{ word_present = \"NOPASSWD\" }} }} }}, unset_is = \"clean\"{by_distribution} }}"
        );
        let library = Library::parse_area("ssh", &ssh_check("a-check", "", &[&read])).unwrap();
        library.check("a-check").unwrap().clone()
    };
    let with = check(", unset_is_by_distribution = { \"ubuntu 24.04\" = \"finding\" }");
    let state =
        |distribution| state_of(&with, distribution, &[(key(Fact::SudoRules, &[]), "none")]);
    assert_eq!(state("debian 13"), (State::Clean, None, vec![]));
    let item = vec!["sudo_rules".to_string()];
    assert_eq!(state("ubuntu 24.04"), (State::Finding, None, item));
    // The item of an unset value has no argument.
    assert!(with.can_have_item(None));
    assert!(!check("").can_have_item(None));
}

/// An area file of `ssh` for the evaluation tests, with the reads and keys given.
fn ssh_check(id: &str, keys: &str, reads: &[&str]) -> String {
    format!(
        "[[check]]\nid = \"{id}\"\narea = \"ssh\"\ntitle = \"A check\"\nclass = \"human-only\"\n\
         exposure = \"hardening\"\ndistributions = [\"debian 13\", \"ubuntu 24.04\"]\n\
         profiles = [\"strict\"]\nadvice = \"Some advice.\"\n{keys}\nread = [\n{}\n]\n",
        reads.join(",\n")
    )
}

const PASSWORD: &str = "{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }";
const GUEST: &str = "{ fact = \"account_state\", argument = \"guest\", finding_when = { equals = \"unlocked\" }, unset_is = \"finding\" }";
const PORT: &str = "{ fact = \"listening\", argument = \"8080\", finding_when = { equals = \"non-local firewall=allowed\" }, finding_when_by_distribution = { \"ubuntu 24.04\" = { in = [\"non-local firewall=allowed\", \"non-local firewall=restricted\"] } } }";
const PENDING: &str =
    "{ fact = \"pending\", finding_when = { has_line = \"p1\" }, unset_is = \"clean\" }";

fn key(fact: Fact, words: &[&str]) -> ReadKey {
    ReadKey {
        fact,
        words: words.iter().map(|w| w.to_string()).collect(),
    }
}

fn complete(value: &str) -> ReadOutcome {
    ReadOutcome::Complete(value.to_string())
}

fn failed(reason: &str) -> ReadOutcome {
    ReadOutcome::Failed {
        reason: reason.to_string(),
        detail: "exit 1".to_string(),
    }
}

fn partial(value: &str) -> ReadOutcome {
    ReadOutcome::Partial {
        value: value.to_string(),
        reason: "output_limit".to_string(),
    }
}

fn evaluate(
    check: &Check,
    distribution: Option<&str>,
    reads: &[(ReadKey, ReadOutcome)],
    requirements: &[(&str, RequirementState)],
) -> Evaluation {
    let reads: BTreeMap<ReadKey, ReadOutcome> = reads.iter().cloned().collect();
    let requirements: BTreeMap<String, RequirementState> = requirements
        .iter()
        .map(|(id, s)| (id.to_string(), s.clone()))
        .collect();
    check.evaluate(&Context {
        distribution,
        reads: &reads,
        requirements: &requirements,
        today: TODAY,
    })
}

fn one_check(text: &str, id: &str) -> Check {
    Library::parse_area("ssh", text)
        .unwrap_or_else(|e| panic!("{e}"))
        .check(id)
        .unwrap()
        .clone()
}

/// Checks with the reads and comparisons that the `ssh` area of the catalogue needs load, and give
/// a finding and clean.
#[test]
fn evaluate_sshd_reads() {
    let option = |keyword: &str, when: &str, unset_is: &str| {
        format!(
            "{{ fact = \"sshd_option\", argument = \"{keyword}\", finding_when = {{ {when} }}, unset_is = \"{unset_is}\" }}"
        )
    };
    let read = |keyword: &str| key(Fact::SshdOption, &[keyword]);
    let run = |check: &Check, reads: &[(ReadKey, &str)]| {
        let reads: Vec<(ReadKey, ReadOutcome)> = reads
            .iter()
            .map(|(k, v)| (k.clone(), complete(v)))
            .collect();
        let e = evaluate(check, Some("debian 13"), &reads, &[]);
        (e.state, e.items)
    };

    let lists = ["allowusers", "allowgroups", "denyusers", "denygroups"];
    let reads = lists.map(|k| option(k, "equals = \"unset\"", "finding"));
    let check = one_check(
        &ssh_check(
            "ssh-access-limited",
            "combine = \"all\"",
            &reads.each_ref().map(String::as_str),
        ),
        "ssh-access-limited",
    );
    let (state, items) = run(&check, &lists.map(|k| (read(k), "unset")));
    assert_eq!(state, State::Finding);
    assert_eq!(items, lists.map(|k| item(k, &["unset"])));
    let mut one_set = lists.map(|k| (read(k), "unset"));
    one_set[1].1 = "admins\nops";
    assert_eq!(run(&check, &one_set).0, State::Clean);

    let weak = option(
        "ciphers",
        "list_has_any = [\"3des-cbc\", \"aes256-cbc\"]",
        "finding",
    );
    let check = one_check(&ssh_check("c", "", &[&weak]), "c");
    let value = "aes128-ctr,aes256-cbc";
    assert_eq!(
        run(&check, &[(read("ciphers"), value)]),
        (State::Finding, vec![item("ciphers", &[value])])
    );
    assert_eq!(
        run(&check, &[(read("ciphers"), "aes128-ctr,aes256-ctr")]).0,
        State::Clean
    );

    // A keyword with one value per line: each line is an element of the list.
    let locale = option("acceptenv", "list_has_any = [\"LC_*\"]", "clean");
    let check = one_check(&ssh_check("c", "", &[&locale]), "c");
    let value = "LANG\nLC_*\nCOLORTERM\nNO_COLOR";
    assert_eq!(
        run(&check, &[(read("acceptenv"), value)]),
        (State::Finding, vec![item("acceptenv", &[value])])
    );
    assert_eq!(
        run(&check, &[(read("acceptenv"), "LANG\nCOLORTERM")]).0,
        State::Clean
    );

    let above = option("logingracetime", "int_above = 60", "finding");
    let zero = option("logingracetime", "equals = \"0\"", "finding");
    let check = one_check(&ssh_check("c", "", &[&above, &zero]), "c");
    for (value, state) in [
        ("120", State::Finding),
        ("0", State::Finding),
        ("60", State::Clean),
        ("1m", State::CheckFailed),
    ] {
        let got = run(&check, &[(read("logingracetime"), value)]).0;
        assert_eq!(got, state, "{value}");
    }

    let overrides = "{ fact = \"sshd_match_keywords\", finding_when = { any_line = { 1 = { in = [\"permitrootlogin\", \"x11forwarding\"] } } }, unset_is = \"clean\" }";
    let check = one_check(&ssh_check("c", "", &[overrides]), "c");
    let keywords = key(Fact::SshdMatchKeywords, &[]);
    assert_eq!(
        run(&check, &[(keywords.clone(), "banner\npermitrootlogin")]),
        (
            State::Finding,
            vec![item("permitrootlogin", &["permitrootlogin"])]
        )
    );
    for value in ["none", "banner"] {
        assert_eq!(
            run(&check, &[(keywords.clone(), value)]).0,
            State::Clean,
            "{value}"
        );
    }
}

#[test]
fn evaluate_distribution_and_requirements() {
    let text = format!(
        "{}{}",
        ssh_check("base", "", &[PASSWORD]),
        ssh_check("needs-base", "requires = [\"base\"]", &[PASSWORD])
    );
    let check = one_check(&text, "needs-base");
    let password = key(Fact::SshPasswordLogin, &[]);
    let reads = [(password.clone(), complete("disabled"))];
    let e = evaluate(&check, None, &reads, &[("base", RequirementState::Clean)]);
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("no_distribution"));
    assert!(e.reads.is_empty());
    let e = evaluate(
        &check,
        Some("debian 12"),
        &reads,
        &[("base", RequirementState::Clean)],
    );
    assert_eq!(e.state, library::State::Skipped);
    assert_eq!(e.state.as_str(), "skipped");
    assert!(e.reads.is_empty() && e.reason.is_none());
    let not_accepted = RequirementState::NotClean {
        state: library::State::Finding,
        reason: None,
    };
    for requirements in [vec![], vec![("base", not_accepted)]] {
        let e = evaluate(&check, Some("debian 13"), &reads, &requirements);
        assert_eq!(e.state, library::State::NotChecked);
        assert_eq!(e.state.as_str(), "not_checked");
        assert_eq!(e.reason.as_deref(), Some("requirement_not_met"));
        assert_eq!(e.requirement.as_deref(), Some("base"));
        assert_eq!(e.reads, std::slice::from_ref(&password));
    }
    let e = evaluate(
        &check,
        Some("debian 13"),
        &reads,
        &[("base", RequirementState::Clean)],
    );
    assert_eq!(e.state, library::State::Clean);
    assert_eq!(e.state.as_str(), "clean");
    assert_eq!(e.reads, [password]);
}

#[test]
fn evaluate_reads() {
    let check = one_check(&ssh_check("c", "", &[GUEST]), "c");
    let guest = key(Fact::AccountState, &["guest"]);
    let run = |outcome: Option<ReadOutcome>| {
        let reads: Vec<(ReadKey, ReadOutcome)> =
            outcome.into_iter().map(|o| (guest.clone(), o)).collect();
        evaluate(&check, Some("debian 13"), &reads, &[])
    };
    let e = run(Some(complete("unlocked")));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.state.as_str(), "finding");
    assert_eq!(e.items, [item("guest", &["unlocked"])]);
    assert_eq!(run(Some(complete("locked"))).state, library::State::Clean);
    // unset_is: the unset word is a finding, with the word as its field.
    let e = run(Some(complete("absent")));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("guest", &["absent"])]);
    // A value that the fact cannot print.
    let e = run(Some(complete("expired")));
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.state.as_str(), "check_failed");
    assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
    // A failed read and an absent read.
    let e = run(Some(failed("helper_failed")));
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("helper_failed"));
    let e = run(None);
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("read_failed"));
    assert_eq!(e.reads, std::slice::from_ref(&guest));
    // A partial value never proves a whole-value comparison, finding or clean.
    for value in ["unlocked", "locked"] {
        let e = run(Some(partial(value)));
        assert_eq!(e.state, library::State::CheckFailed);
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
        assert!(e.items.is_empty());
    }

    // unset_is = "clean", and a comparison that the value cannot satisfy.
    let check = one_check(&ssh_check("c", "", &[PENDING]), "c");
    let pending = key(Fact::Pending, &[]);
    let e = evaluate(
        &check,
        Some("debian 13"),
        &[(pending.clone(), complete("none"))],
        &[],
    );
    assert_eq!(e.state, library::State::Clean);
    let e = evaluate(
        &check,
        Some("debian 13"),
        &[(pending.clone(), complete("p0\np1"))],
        &[],
    );
    assert_eq!(e.items, [item("p1", &[])]);
    let e = evaluate(
        &check,
        Some("debian 13"),
        &[(pending, complete("p1\np0"))],
        &[],
    );
    assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
}

/// The facts with fields, as whole checks. `unset_is` decides the value `none` before the
/// comparison reads fields.
#[test]
fn evaluate_lines_with_fields() {
    let read = |fact: &str, comparison: &str, unset: &str| {
        format!("{{ fact = \"{fact}\", finding_when = {comparison}{unset} }}")
    };
    let run = |fact: Fact, comparison: &str, unset: &str, value: &str| {
        let text = ssh_check("c", "", &[&read(fact.name(), comparison, unset)]);
        evaluate(
            &one_check(&text, "c"),
            Some("debian 13"),
            &[(key(fact, &[]), complete(value))],
            &[],
        )
    };
    let clean = ", unset_is = \"clean\"";
    let finding = ", unset_is = \"finding\"";

    let missing = "{ any_line = { 2 = { equals = \"missing\" } } }";
    for value in [
        "none",
        "seawall-p1 loaded",
        "seawall-p1 loaded\nseawall-p2 loaded",
    ] {
        let e = run(Fact::SeawallTables, missing, clean, value);
        assert_eq!(e.state, library::State::Clean, "{value:?}");
    }
    let e = run(
        Fact::SeawallTables,
        missing,
        clean,
        "seawall-p1 loaded\nseawall-p2 missing",
    );
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("seawall-p2", &["seawall-p2", "missing"])]);

    let open = "{ any_line = { 3 = { equals = \"non-local\" }, 5 = { equals = \"no\" } } }";
    for value in [
        "none",
        "tcp 22 non-local ssh.service yes",
        "tcp 22 non-local ssh.service yes\ntcp 53 local - no",
    ] {
        let e = run(Fact::ListeningPorts, open, clean, value);
        assert_eq!(e.state, library::State::Clean, "{value:?}");
    }
    let e = run(
        Fact::ListeningPorts,
        open,
        clean,
        "tcp 22 non-local ssh.service yes\ntcp 80 non-local - no",
    );
    assert_eq!(
        e.items,
        [item("tcp/80", &["tcp", "80", "non-local", "-", "no"])]
    );

    // `no_line` with `none` as a finding: one item.
    for (fact, comparison) in [
        (
            Fact::SeawallTables,
            "{ no_line = { 2 = { equals = \"loaded\" } } }",
        ),
        (
            Fact::ListeningPorts,
            "{ no_line = { 2 = { equals = \"22\" } } }",
        ),
    ] {
        let e = run(fact, comparison, finding, "none");
        assert_eq!(e.state, library::State::Finding, "{comparison}");
        assert_eq!(e.items.len(), 1, "{comparison}");
    }

    // A read of a fact that can print `none` must say what `none` means.
    for (fact, comparison) in [("seawall_tables", missing), ("listening_ports", open)] {
        let text = ssh_check("c", "", &[&read(fact, comparison, "")]);
        assert!(Library::parse_area("ssh", &text).is_err(), "{fact}");
    }
    let guard = "{ any_line = { 3 = { equals = \"no\" } } }";
    let e = run(Fact::FirewallInput, guard, "", "ufw drop no yes");
    assert_eq!(e.items, [item("ufw", &["ufw", "drop", "no", "yes"])]);
}

/// The evaluation of a check of the unit facts on Debian 13, with one complete value per read.
fn evaluate_units(reads: &[&str], values: &[(ReadKey, &str)]) -> Evaluation {
    let check = one_check(&ssh_check("c", "", reads), "c");
    let outcomes: Vec<(ReadKey, ReadOutcome)> = values
        .iter()
        .map(|(k, v)| (k.clone(), complete(v)))
        .collect();
    evaluate(&check, Some("debian 13"), &outcomes, &[])
}

#[test]
fn evaluate_unit() {
    let read = |unit: &str, table: &str| {
        format!(
            "{{ fact = \"unit\", argument = \"{unit}\", finding_when = {{ any_line = {table} }}, unset_is = \"clean\" }}"
        )
    };
    let active = "{ 2 = { equals = \"active\" } }";
    let service = key(Fact::Unit, &["avahi-daemon.service"]);
    let socket = key(Fact::Unit, &["avahi-daemon.socket"]);
    let one = read("avahi-daemon.service", active);
    for (value, items) in [
        ("not-found", vec![]),
        ("enabled inactive", vec![]),
        (
            "disabled active",
            vec![item("avahi-daemon.service", &["disabled", "active"])],
        ),
    ] {
        let e = evaluate_units(&[&one], &[(service.clone(), value)]);
        let state = if items.is_empty() {
            State::Clean
        } else {
            State::Finding
        };
        assert_eq!(e.state, state, "{value}");
        assert_eq!(e.items, items, "{value}");
    }
    let e = evaluate_units(&[&one], &[(service.clone(), "enabled sleeping")]);
    assert_eq!(e.state, State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
    // Two units with the same value are two items.
    let e = evaluate_units(
        &[&one, &read("avahi-daemon.socket", active)],
        &[
            (service.clone(), "enabled active"),
            (socket, "enabled active"),
        ],
    );
    assert_eq!(
        e.items,
        [
            item("avahi-daemon.service", &["enabled", "active"]),
            item("avahi-daemon.socket", &["enabled", "active"]),
        ]
    );
    // One unit read twice, for its unit file state and for its active state, is one item.
    let enabled = read("avahi-daemon.service", "{ 1 = { equals = \"enabled\" } }");
    let e = evaluate_units(&[&enabled, &one], &[(service, "enabled active")]);
    assert_eq!(
        e.items,
        [item("avahi-daemon.service", &["enabled", "active"])]
    );
}

#[test]
fn evaluate_active_units() {
    let failed_unit = "{ fact = \"active_units\", finding_when = { any_line = { 3 = { equals = \"failed\" } } } }";
    let restarts =
        "{ fact = \"active_units\", finding_when = { any_line = { 5 = { int_above = 0 } } } }";
    let units = key(Fact::ActiveUnits, &[]);
    let value = "a.service simple active running 0\n\
                 b.service oneshot failed failed 0\n\
                 c.service simple activating auto-restart 3";
    let e = evaluate_units(&[failed_unit, restarts], &[(units.clone(), value)]);
    assert_eq!(e.state, State::Finding);
    assert_eq!(
        e.items,
        [
            item(
                "b.service",
                &["b.service", "oneshot", "failed", "failed", "0"]
            ),
            item(
                "c.service",
                &["c.service", "simple", "activating", "auto-restart", "3"]
            ),
        ]
    );
    let clean = "a.service simple active running 0";
    let e = evaluate_units(&[failed_unit, restarts], &[(units, clean)]);
    assert_eq!(e.state, State::Clean);
}

/// `none` is a plain value of a configuration file, and only `unset` is its unset word.
#[test]
fn evaluate_configuration_reads() {
    const STORAGE: &str = "{ fact = \"config_value\", argument = \"coredump Storage\", finding_when = { not_equals = \"none\" }, unset_is = \"finding\" }";
    const LOGINS: &str = "{ fact = \"limits\", argument = \"maxlogins\", finding_when = { int_above = 10 }, unset_is = \"finding\" }";
    const STACK: &str = "{ fact = \"pam_stack\", argument = \"login\", finding_when = { no_line = { 3 = { equals = \"pam_unix.so\" } } }, unset_is = \"clean\" }";
    let state = |read: &str, fact: Fact, words: &[&str], value: &str| {
        let check = one_check(&ssh_check("c", "", &[read]), "c");
        let reads = [(key(fact, words), complete(value))];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        (e.state, e.items.into_iter().map(|i| i.key).next())
    };
    let clean = (State::Clean, None);
    let finding = |key: &str| (State::Finding, Some(key.to_string()));
    let storage = |value| state(STORAGE, Fact::ConfigValue, &["coredump", "Storage"], value);
    assert_eq!(storage("none"), clean);
    assert_eq!(storage("external"), finding("coredump Storage"));
    assert_eq!(storage("absent"), finding("coredump Storage"));
    assert_eq!(storage("unset"), finding("coredump Storage"));
    let logins = |value| state(LOGINS, Fact::Limits, &["maxlogins"], value);
    assert_eq!(logins("10"), clean);
    for value in ["11", "unlimited", "unset"] {
        assert_eq!(logins(value), finding("maxlogins"), "{value}");
    }
    let stack = |value| state(STACK, Fact::PamStack, &["login"], value);
    assert_eq!(stack("auth required pam_unix.so -"), clean);
    assert_eq!(stack("auth required pam_deny.so -"), finding("login"));
    for value in ["absent", "none"] {
        assert_eq!(stack(value), clean, "{value}");
    }
    // any_line: one item for the stack, keyed by the service, with each matching rule.
    const NULLOK: &str = "{ fact = \"pam_stack\", argument = \"common-auth\", finding_when = { any_line = { 3 = { equals = \"pam_unix.so\" }, 4 = { word_present = \"nullok\" } } }, unset_is = \"clean\" }";
    let rules = [
        "auth required pam_unix.so nullok",
        "auth required pam_deny.so -",
        "password required pam_unix.so nullok,yescrypt",
    ]
    .join("\n");
    let check = one_check(&ssh_check("c", "", &[NULLOK]), "c");
    let service = item(
        "common-auth",
        &[
            "auth required pam_unix.so nullok",
            "password required pam_unix.so nullok,yescrypt",
        ],
    );
    for outcome in [complete(&rules), partial(&format!("{rules}\nauth req"))] {
        let reads = [(key(Fact::PamStack, &["common-auth"]), outcome)];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!(e.items, std::slice::from_ref(&service));
    }
    // A read of each of them needs unset_is.
    for read in [STORAGE, LOGINS, STACK] {
        let text = read
            .replace(", unset_is = \"finding\"", "")
            .replace(", unset_is = \"clean\"", "");
        assert_ne!(text, read);
        let refused = Library::parse_area("ssh", &ssh_check("c", "", &[&text]));
        assert!(
            matches!(refused, Err(FormatError::BadUnsetIs(_))),
            "{refused:?}"
        );
    }
}

/// The stack of a service of a default machine, from the fixtures of crates/protocol.
fn pam_stack(machine: &str, service: &str) -> String {
    protocol::parse::pam::stack(service, |name, _| {
        let path = repo()
            .join("crates/protocol/tests/fixtures/pam")
            .join(format!("{machine}.{name}"));
        Ok(fs::read_to_string(path).ok())
    })
    .unwrap()
}

/// The line comparisons find an argument at any place in field 4, and can read a rule with no
/// argument.
#[test]
fn line_comparisons_on_pam_stacks() {
    let finds = |text: &str, value: &str| {
        !comparison(text)
            .evaluate("login", value, TODAY)
            .unwrap()
            .is_empty()
    };
    let nullok =
        "{ any_line = { 3 = { equals = \"pam_unix.so\" }, 4 = { word_present = \"nullok\" } } }";
    let weak =
        "{ any_line = { 3 = { equals = \"pam_unix.so\" }, 4 = { word_missing = \"yescrypt\" } } }";
    let no_unix = "{ no_line = { 3 = { equals = \"pam_unix.so\" } } }";
    let no_quality = "{ no_line = { 3 = { equals = \"pam_pwquality.so\" } } }";
    for machine in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
        let auth = pam_stack(machine, "common-auth");
        assert!(finds(nullok, &auth), "{auth}");
        assert!(!finds(no_unix, &auth), "{auth}");
        let password = pam_stack(machine, "common-password");
        assert!(!finds(nullok, &password), "{password}");
        assert!(!finds(weak, &password), "{password}");
        assert!(finds(no_quality, &password), "{password}");
    }
    for (arguments, found) in [
        ("nullok", true),
        ("nullok try_first_pass", true),
        ("try_first_pass nullok", true),
        ("db=x nullok audit", true),
        ("nullok_secure", true),
        ("", false),
        ("try_first_pass", false),
        ("db=nullok", false),
    ] {
        let text = format!("auth required pam_unix.so {arguments}");
        let stack = protocol::parse::pam::stack("s", |_, _| Ok(Some(text.clone()))).unwrap();
        assert_eq!(finds(nullok, &stack), found, "{stack}");
    }
}

/// A field with a list matches when every comparison of the list does.
#[test]
fn a_field_takes_a_list_of_comparisons() {
    let table =
        "{ 1 = { equals = \"a\" }, 2 = [{ word_present = \"x\" }, { word_missing = \"y\" }] }";
    let any = comparison(&format!("{{ any_line = {table} }}"));
    let no = comparison(&format!("{{ no_line = {table} }}"));
    for (line, matches) in [
        ("a x", true),
        ("a x,y", false),
        ("a z", false),
        ("b x", false),
    ] {
        assert_eq!(
            !any.evaluate("k", line, TODAY).unwrap().is_empty(),
            matches,
            "{line}"
        );
        assert_eq!(
            no.evaluate("k", line, TODAY).unwrap().is_empty(),
            matches,
            "{line}"
        );
    }
    // The item of no_line names each field once.
    assert_eq!(
        no.evaluate("k", "b x", TODAY),
        Ok(vec![item("k", &["1", "2"])])
    );
    // A false comparison settles the line, and otherwise one that cannot be read is an error.
    let c = comparison("{ any_line = { 1 = [{ int_above = 5 }, { equals = \"x\" }] } }");
    assert_eq!(c.evaluate("k", "y", TODAY), Ok(Vec::new()));
    assert_eq!(c.evaluate("k", "x", TODAY), Err(Unexpected::Value));
    // A list of one comparison is that comparison.
    assert_eq!(
        comparison("{ any_line = { 1 = [{ equals = \"a\" }] } }"),
        comparison("{ any_line = { 1 = { equals = \"a\" } } }")
    );
}

#[test]
fn word_int_above_reads_the_number_of_a_word() {
    let i64_over = "delay=9223372036854775808";
    let i128_over = format!("delay={}", "9".repeat(40));
    compares(
        "{ word_int_above = { delay = 3999999 } }",
        &[
            "delay=3999999",
            "delay=-1",
            "-",
            "nullok",
            "<blanked>",
            "remember=4000000",
            "xdelay=4000000",
            // The last word counts.
            "delay=4000000,delay=1",
        ],
        &[
            "delay=4000000",
            "nullok,delay=4000000,<blanked>",
            "delay=1,delay=4000000",
            i64_over,
        ],
        &["delay=", "delay=x", &i128_over],
    );
    compares(
        "{ word_int_above = { remember = -1 } }",
        &["obscure,yescrypt", "remember=-1"],
        &["remember=0", "remember=5"],
        &[],
    );
}

/// `unlimited` is above every bound.
#[test]
fn integer_comparisons_read_unlimited() {
    compares(
        "{ int_above = 10 }",
        &["10", "0", "-1"],
        // The last two are over the largest i64.
        &[
            "11",
            "unlimited",
            "9223372036854775808",
            "18446744073709551614",
        ],
        &["", "Unlimited", "unset", "infinity"],
    );
    compares(
        "{ int_below = 10 }",
        &["10", "unlimited", "18446744073709551614"],
        &["9", "-1"],
        &["", "unset"],
    );
}

#[test]
fn evaluate_partial_values() {
    // has_line: a complete line of a partial value proves the finding. The last line may be
    // cut, so it proves nothing.
    let check = one_check(&ssh_check("c", "", &[PENDING]), "c");
    let pending = key(Fact::Pending, &[]);
    let run = |check: &Check, value: &str| {
        evaluate(
            check,
            Some("debian 13"),
            &[(pending.clone(), partial(value))],
            &[],
        )
    };
    let e = run(&check, "p0\np1\np2");
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("p1", &[])]);
    for value in ["p0\np1", "p1", "p0\np2"] {
        let e = run(&check, value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
    }
    // lacks_line: the line may sit in the part that was cut, so a partial value never proves
    // its absence.
    let lacks =
        "{ fact = \"pending\", finding_when = { lacks_line = \"p1\" }, unset_is = \"clean\" }";
    let check = one_check(&ssh_check("c", "", &[lacks]), "c");
    for value in ["p0\np2\np3", "p0\np1\np2"] {
        let e = run(&check, value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
        assert!(e.items.is_empty());
    }
    // Complete lines that the fact cannot print are a failed read, as for a complete value.
    let check = one_check(&ssh_check("c", "", &[PENDING]), "c");
    let not_empty =
        "{ fact = \"pending\", finding_when = { not_empty = true }, unset_is = \"clean\" }";
    let not_empty = one_check(&ssh_check("c", "", &[not_empty]), "c");
    for (check, value) in [
        (&check, "plan 1\np1\np2"),
        (&not_empty, "plan 1\np"),
        (&not_empty, "\np1"),
    ] {
        let e = run(check, value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
        assert!(e.items.is_empty());
    }
}

#[test]
fn only_line_comparisons_prove_on_partial() {
    let proves = [
        "{ has_line = \"a\" }",
        "{ any_line = { 1 = { equals = \"a\" } } }",
        "{ duplicate_field = 1 }",
        "{ not_empty = true }",
    ];
    let never = [
        "{ equals = \"a\" }",
        "{ not_equals = \"a\" }",
        "{ in = [\"a\"] }",
        "{ not_in = [\"a\"] }",
        "{ int_below = 1 }",
        "{ int_above = 1 }",
        "{ mode_exceeds = \"0644\" }",
        "{ owner_not = \"root\" }",
        "{ group_not_in = [\"root\"] }",
        "{ word_missing = \"a\" }",
        "{ word_present = \"a\" }",
        "{ list_has_any = [\"a\"] }",
        "{ lacks_line = \"a\" }",
        "{ no_line = { 1 = { equals = \"a\" } } }",
        "{ version_below = \"1.0-1\" }",
        "{ support_ended = true }",
        "{ word_int_above = { delay = 1 } }",
    ];
    assert_eq!(proves.len() + never.len(), 21);
    for text in proves {
        assert!(comparison(text).proves_on_partial(), "{text}");
    }
    for text in never {
        assert!(!comparison(text).proves_on_partial(), "{text}");
    }
}

#[test]
fn evaluate_by_distribution() {
    let check = one_check(&ssh_check("c", "", &[PORT]), "c");
    let port = key(Fact::Listening, &["8080"]);
    let reads = [(port, complete("non-local firewall=restricted"))];
    assert_eq!(
        evaluate(&check, Some("debian 13"), &reads, &[]).state,
        library::State::Clean
    );
    let e = evaluate(&check, Some("ubuntu 24.04"), &reads, &[]);
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("8080", &["non-local firewall=restricted"])]);
}

#[test]
fn evaluate_combine() {
    let admin = GUEST.replace("guest", "admin");
    let reads_of = |guest: ReadOutcome, admin: Option<ReadOutcome>| {
        let mut reads = vec![(key(Fact::AccountState, &["guest"]), guest)];
        reads.extend(admin.map(|a| (key(Fact::AccountState, &["admin"]), a)));
        reads
    };
    let any = one_check(&ssh_check("c", "", &[GUEST, &admin, GUEST]), "c");
    let all = one_check(&ssh_check("c", "combine = \"all\"", &[GUEST, &admin]), "c");
    // needed_reads: no read twice, in read order.
    assert_eq!(
        any.needed_reads(),
        [
            key(Fact::AccountState, &["guest"]),
            key(Fact::AccountState, &["admin"])
        ]
    );
    let d = Some("debian 13");

    let e = evaluate(
        &any,
        d,
        &reads_of(complete("unlocked"), Some(failed("x"))),
        &[],
    );
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("guest", &["unlocked"])]);
    let e = evaluate(
        &any,
        d,
        &reads_of(complete("locked"), Some(failed("x"))),
        &[],
    );
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("x"))
    );
    let e = evaluate(
        &any,
        d,
        &reads_of(complete("locked"), Some(complete("locked"))),
        &[],
    );
    assert_eq!(e.state, library::State::Clean);
    let e = evaluate(
        &any,
        d,
        &reads_of(complete("unlocked"), Some(complete("absent"))),
        &[],
    );
    assert_eq!(
        e.items,
        [item("guest", &["unlocked"]), item("admin", &["absent"])]
    );

    let e = evaluate(
        &all,
        d,
        &reads_of(complete("unlocked"), Some(complete("unlocked"))),
        &[],
    );
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(
        e.items,
        [item("guest", &["unlocked"]), item("admin", &["unlocked"])]
    );
    let e = evaluate(
        &all,
        d,
        &reads_of(complete("unlocked"), Some(complete("locked"))),
        &[],
    );
    assert_eq!(e.state, library::State::Clean);
    let e = evaluate(
        &all,
        d,
        &reads_of(complete("locked"), Some(failed("x"))),
        &[],
    );
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("x"))
    );
    let e = evaluate(&all, d, &reads_of(complete("unlocked"), None), &[]);
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("read_failed"))
    );
    let e = evaluate(
        &all,
        d,
        &reads_of(complete("locked"), Some(partial("locked"))),
        &[],
    );
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("output_limit"))
    );

    // Two items with one key and different fields both stay.
    let lacks = |line: &str| {
        format!(
            "{{ fact = \"pending\", finding_when = {{ lacks_line = \"{line}\" }}, unset_is = \"clean\" }}"
        )
    };
    let two = one_check(&ssh_check("c", "", &[&lacks("p1"), &lacks("p2")]), "c");
    let e = evaluate(&two, d, &[(key(Fact::Pending, &[]), complete("p3"))], &[]);
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(
        e.items,
        [item("pending", &["p1"]), item("pending", &["p2"])]
    );
}

/// `first-and-any` needs a finding of the first read and of one other read.
#[test]
fn evaluate_first_and_any() {
    let read = |name: &str| GUEST.replace("guest", name);
    let reads = [read("guest"), read("admin"), read("test")];
    let reads: Vec<&str> = reads.iter().map(String::as_str).collect();
    let check = one_check(&ssh_check("c", "combine = \"first-and-any\"", &reads), "c");
    let run = |outcomes: [ReadOutcome; 3]| {
        let keys = ["guest", "admin", "test"].map(|name| key(Fact::AccountState, &[name]));
        let reads: Vec<_> = keys.into_iter().zip(outcomes).collect();
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        let items: Vec<String> = e.items.into_iter().map(|i| i.key).collect();
        (e.state, e.reason, items)
    };
    let (yes, no) = (|| complete("unlocked"), || complete("locked"));
    let clean = (State::Clean, None, vec![]);
    let finding = |keys: &[&str]| {
        let keys = keys.iter().map(|k| k.to_string()).collect();
        (State::Finding, None, keys)
    };
    let failed_with = |reason: &str| (State::CheckFailed, Some(reason.to_string()), vec![]);
    assert_eq!(run([no(), yes(), yes()]), clean);
    assert_eq!(run([yes(), no(), no()]), clean);
    assert_eq!(run([no(), no(), no()]), clean);
    assert_eq!(run([yes(), yes(), no()]), finding(&["guest", "admin"]));
    assert_eq!(run([yes(), no(), yes()]), finding(&["guest", "test"]));
    // A failed read leaves the check open, unless the other reads are a finding.
    assert_eq!(run([failed("x"), yes(), yes()]), failed_with("x"));
    assert_eq!(run([yes(), failed("x"), no()]), failed_with("x"));
    assert_eq!(run([no(), no(), failed("x")]), failed_with("x"));
    assert_eq!(
        run([yes(), failed("x"), yes()]),
        finding(&["guest", "test"])
    );
    let old = run([yes(), failed("helper_too_old"), no()]);
    assert_eq!(old.0, State::NotChecked);
}

/// A read with `module_line`: each rule of the module has its own value, and a failed read is never
/// clean.
#[test]
fn a_module_line_beats_the_file() {
    const DENY: &str = "{ fact = \"config_value\", argument = \"faillock deny\", module_line = \"common-auth\", finding_when = { int_above = 5 }, unset_is = \"clean\" }";
    let check = one_check(&ssh_check("c", "", &[DENY]), "c");
    let (file, stack) = (
        key(Fact::ConfigValue, &["faillock", "deny"]),
        key(Fact::PamStack, &["common-auth"]),
    );
    assert_eq!(check.needed_reads(), [file.clone(), stack.clone()]);
    let run = |on_file: ReadOutcome, on_stack: ReadOutcome| {
        let reads = [(file.clone(), on_file), (stack.clone(), on_stack)];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        let fields: Vec<String> = e.items.iter().flat_map(|i| i.fields.clone()).collect();
        assert!(e.items.iter().all(|i| i.key == "faillock deny"));
        (e.state, e.reason, fields)
    };
    let rules = |arguments: &[&str]| {
        let rules = arguments.iter();
        let rules = rules.map(|a| format!("auth required /lib/security/pam_faillock.so {a}"));
        rules.collect::<Vec<_>>().join("\n")
    };
    let clean = (State::Clean, None, vec![]);
    let finding = |fields: &[&str]| {
        let fields = fields.iter().map(|f| f.to_string()).collect();
        (State::Finding, None, fields)
    };
    let failed_with = |reason: &str| (State::CheckFailed, Some(reason.to_string()), vec![]);
    // The item names the word of the line, or the value of the file.
    let one_weak = rules(&["preauth,deny=100", "authfail,deny=5"]);
    assert_eq!(
        run(complete("5"), complete(&one_weak)),
        finding(&["deny=100"])
    );
    let one_file = rules(&["preauth,deny=100", "authfail"]);
    assert_eq!(
        run(complete("9"), complete(&one_file)),
        finding(&["deny=100", "9"])
    );
    // Another module, a flag of the same name and a stack with no rule leave the file.
    for other in ["auth required pam_x.so deny=100", "none", "absent"] {
        assert_eq!(run(complete("5"), complete(other)), clean, "{other}");
        assert_eq!(
            run(complete("9"), complete(other)),
            finding(&["9"]),
            "{other}"
        );
    }
    assert_eq!(run(complete("5"), complete(&rules(&["deny"]))), clean);
    // Failed reads.
    let strong = rules(&["preauth,deny=5", "authfail,deny=5"]);
    assert_eq!(run(complete("5"), failed("x")), failed_with("x"));
    assert_eq!(run(complete("9"), failed("x")), failed_with("x"));
    assert_eq!(run(failed("x"), complete("none")), failed_with("x"));
    assert_eq!(
        run(failed("x"), complete(&rules(&["preauth"]))),
        failed_with("x")
    );
    assert_eq!(run(failed("x"), complete(&strong)), clean);
    assert_eq!(
        run(failed("x"), complete(&one_file)),
        finding(&["deny=100"])
    );
    assert_eq!(
        run(complete("5"), failed("helper_too_old")).0,
        State::NotChecked
    );
    let over = rules(&[&format!("deny={}", "9".repeat(40))]);
    let unexpected = failed_with("unexpected_value");
    assert_eq!(run(complete("5"), complete(&over)), unexpected);
    assert_eq!(run(complete("5"), complete("not a rule")), unexpected);
    // A cut stack proves only a finding on a line that arrived whole.
    let cut = |lines: &str| run(complete("5"), partial(lines));
    assert_eq!(cut(&format!("{one_weak}\nauth re")), finding(&["deny=100"]));
    assert_eq!(
        cut(&format!("{strong}\nauth re")),
        failed_with("output_limit")
    );
    assert_eq!(cut(&rules(&["deny=100"])), failed_with("output_limit"));
    let other = "auth required pam_x.so -\nauth re";
    assert_eq!(
        run(complete("9"), partial(other)),
        failed_with("output_limit")
    );
    // With no outcome for the stack, the check fails.
    let e = evaluate(&check, Some("debian 13"), &[(file, complete("5"))], &[]);
    assert_eq!(e.reason.as_deref(), Some("read_failed"));
}

/// `pam_faillock.so` ignores a time over 604800 on its line, and reads another number than the word has
/// for a negative number and for one that is too large for its type.
#[test]
fn a_faillock_argument_counts_as_the_module_reads_it() {
    let run = |id: &str, on_file: &str, arguments: &str| {
        let library = Library::built_in().unwrap();
        let check = library.check(id).unwrap();
        let requirements = [("pam-faillock-present", RequirementState::Clean)];
        let reads: Vec<(ReadKey, ReadOutcome)> = check
            .needed_reads()
            .into_iter()
            .map(|key| {
                let value = match key.fact {
                    Fact::PamStack => format!("auth required pam_faillock.so {arguments}"),
                    _ => on_file.to_string(),
                };
                (key, complete(&value))
            })
            .collect();
        let e = evaluate(check, Some("debian 13"), &reads, &requirements);
        let fields: Vec<String> = e.items.iter().flat_map(|i| i.fields.clone()).collect();
        (e.state, e.reason, fields.join(" "))
    };
    let clean = || (State::Clean, None, String::new());
    let finding = |field: &str| (State::Finding, None, field.to_string());
    let unexpected = || {
        let reason = Some("unexpected_value".to_string());
        (State::CheckFailed, reason, String::new())
    };
    let (deny, interval, unlock) = (
        "pam-faillock-deny",
        "pam-faillock-interval",
        "pam-faillock-unlock-time",
    );
    for (id, on_file, arguments, expected) in [
        // A time over the maximum leaves the file, or an earlier argument.
        (unlock, "unset", "unlock_time=2592000", finding("unset")),
        (unlock, "900", "unlock_time=2592000", clean()),
        (interval, "60", "fail_interval=2592000", finding("60")),
        (interval, "unset", "fail_interval=604801", clean()),
        (unlock, "unset", "unlock_time=604800", clean()),
        (unlock, "60", "unlock_time=900,unlock_time=604801", clean()),
        (
            unlock,
            "900",
            "unlock_time=60,unlock_time=604801",
            finding("unlock_time=60"),
        ),
        // The module reads another number than these words have.
        (deny, "5", "deny=-1", unexpected()),
        (deny, "5", "deny=65536", unexpected()),
        (interval, "900", "fail_interval=-1", unexpected()),
        (unlock, "900", "unlock_time=-1", unexpected()),
        (unlock, "900", "unlock_time=4294967296", unexpected()),
        (
            unlock,
            "900",
            "unlock_time=-1,unlock_time=604801",
            unexpected(),
        ),
        // A later argument that the module takes beats them.
        (deny, "9", "deny=-1,deny=5", clean()),
        (deny, "5", "deny=65535", finding("deny=65535")),
        // Zeros at the start change nothing, and 0 turns the lock off or keeps it closed.
        (deny, "5", "deny=00", finding("deny=00")),
        (deny, "9", "deny=05", clean()),
        (unlock, "60", "unlock_time=00", clean()),
    ] {
        assert_eq!(
            run(id, on_file, arguments),
            expected,
            "{id} {on_file} {arguments}"
        );
    }
}

/// A read whose fact is newer than the helper leaves the check open, unless the check is a finding
/// or another read failed.
#[test]
fn evaluate_reads_that_the_helper_does_not_know() {
    let admin = GUEST.replace("guest", "admin");
    let old = || failed("helper_too_old");
    let run = |keys: &str, guest: ReadOutcome, other: ReadOutcome| {
        let check = one_check(&ssh_check("c", keys, &[GUEST, &admin]), "c");
        let reads = [
            (key(Fact::AccountState, &["guest"]), guest),
            (key(Fact::AccountState, &["admin"]), other),
        ];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!(e.requirement, None);
        assert_eq!(e.reads.len(), 2);
        (e.state, e.reason)
    };
    let not_checked = (
        library::State::NotChecked,
        Some("helper_too_old".to_string()),
    );
    let read_failed = (library::State::CheckFailed, Some("read_failed".to_string()));
    let all = "combine = \"all\"";

    assert_eq!(
        run("", complete("unlocked"), old()),
        (library::State::Finding, None)
    );
    for keys in ["", all] {
        assert_eq!(run(keys, old(), failed("read_failed")), read_failed);
        assert_eq!(run(keys, failed("read_failed"), old()), read_failed);
        assert_eq!(run(keys, old(), old()), not_checked);
        assert_eq!(run(keys, complete("locked"), old()), not_checked);
    }
    assert_eq!(run(all, complete("unlocked"), old()), not_checked);
    assert_eq!(
        run(all, complete("unlocked"), failed("read_failed")),
        read_failed
    );
}

/// The keys that an item of each built-in check can have.
#[test]
fn items_of_the_built_in_checks() {
    let library = built_in();
    for (id, fits, refused) in [
        ("ssh-password-login", None, Some("ssh_password_login")),
        ("default-account-unlocked", Some("guest"), Some("root")),
        ("management-port-public", Some("8080"), Some("22")),
        ("cron-d-perms", Some("cron_d"), Some("directory")),
        ("at-files-perms", Some("/etc/at.deny"), Some("file")),
        ("cron-active", Some("cron.service"), Some("cron")),
        ("package-below-fixed", Some("libde265-0"), Some("openssl")),
        (
            "accounts-inactive",
            Some("useradd_defaults INACTIVE"),
            Some("INACTIVE"),
        ),
        ("boot-os-supported", None, Some("os_release")),
        // The item of `file_meta` is the read, and one of `glob_meta` is a path.
        ("sudoers-perms", Some("sudoers"), Some("file")),
        (
            "sudoers-dropin-perms",
            Some("/etc/sudoers.d/a"),
            Some("file"),
        ),
        ("sudo-installed", Some("sudo"), Some("openssl")),
        ("su-restricted", Some("su"), Some("auth required")),
        // The item of `no_line` is the read, and `sudo_defaults` takes no argument.
        ("sudo-use-pty", None, Some("use_pty")),
    ] {
        let check = get(&library, id);
        assert!(check.can_have_item(fits), "{id}");
        assert!(!check.can_have_item(refused), "{id}");
        assert_eq!(check.can_have_item(None), fits.is_none(), "{id}");
        assert!(!check.can_have_item(Some("")), "{id}");
    }
}

/// An item of `any_line` has field 1 of its line as the key, or for a socket its protocol and port,
/// never the whole line.
#[test]
fn items_of_a_line_with_fields() {
    for (fact, field, keys, line) in [
        (
            "listening_ports",
            "5 = { equals = \"no\" }",
            ["tcp/80", "udp/65535"],
            "tcp 80 non-local - no",
        ),
        (
            "firewall_input",
            "2 = { equals = \"accept\" }",
            ["none", "ufw"],
            "none accept no no",
        ),
        (
            "seawall_tables",
            "2 = { equals = \"missing\" }",
            ["seawall-p1", "seawall-p2"],
            "seawall-p1 missing",
        ),
    ] {
        let unset = if fact == "firewall_input" {
            ""
        } else {
            ", unset_is = \"clean\""
        };
        let read = format!(
            "{{ fact = \"{fact}\", finding_when = {{ any_line = {{ {field} }} }}{unset} }}"
        );
        let check = one_check(&ssh_check("c", "", &[&read]), "c");
        for key in keys {
            assert!(check.can_have_item(Some(key)), "{fact} {key}");
        }
        for key in [line, "80", "tcp", "tcp/", "tcp/no", "missing", fact, ""] {
            assert!(!check.can_have_item(Some(key)), "{fact} {key:?}");
        }
        assert!(!check.can_have_item(None), "{fact}");
    }
}

/// An item of `duplicate_field` has the shared value as its key, not the name in field 1.
#[test]
fn items_of_a_shared_value() {
    for fact in ["accounts", "groups"] {
        let read = format!("{{ fact = \"{fact}\", finding_when = {{ duplicate_field = 2 }} }}");
        let check = one_check(&ssh_check("c", "", &[&read]), "c");
        for key in ["0", "1000"] {
            assert!(check.can_have_item(Some(key)), "{fact} {key}");
        }
        for key in ["root", "-1", "007", fact, ""] {
            assert!(!check.can_have_item(Some(key)), "{fact} {key:?}");
        }
        assert!(!check.can_have_item(None), "{fact}");
    }
}

const PLAN_AREA: &str = r#"
[defaults]
area = "accounts"
class = "reversible"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
exposure = "initial-access"

[[check]]
id = "password"
title = "Password login is off"
advice = "Some advice."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]
fix = { step = "ssh_disable_password_login" }

[[check]]
id = "account"
title = "The account is locked"
advice = "Some advice."
read = [{ fact = "account_state", argument = "guest", finding_when = { equals = "unlocked" }, unset_is = "clean" }]
fix = { step = "account_lock" }

[[check]]
id = "port"
title = "The port is restricted"
profiles = ["strict"]
advice = "Some advice."
read = [{ fact = "listening", argument = "8080", finding_when = { equals = "non-local firewall=allowed" } }]
fix = { step = "firewall_restrict_port", allowed = "10.0.0.0/8" }

[[check]]
id = "advice-only"
title = "Advice only"
class = "human-only"
advice = "Some advice."
read = [{ fact = "os_release", finding_when = { equals = "debian 12" } }]
"#;

#[test]
fn plans() {
    let library = Library::parse_area("accounts", PLAN_AREA).unwrap();
    let inputs = PlanInputs::default();
    let plan = |id: &str, key: &str| library.check(id).unwrap().plan(&item(key, &[]), &inputs);

    let p = plan("password", "ssh_password_login").unwrap();
    assert_eq!(p.step, StepType::SshDisablePasswordLogin);
    assert!(p.words.is_empty());
    assert_eq!(p.health, [HealthSpec::SshReconnect]);
    assert!(p.expected_closed_ports.is_empty() && p.expected_stopped_units.is_empty());

    let p = plan("account", "guest").unwrap();
    assert_eq!(p.step, StepType::AccountLock);
    assert_eq!(p.words, ["guest"]);
    assert_eq!(p.health, [HealthSpec::SshReconnect]);
    assert!(p.expected_closed_ports.is_empty());

    let p = plan("port", "8080").unwrap();
    assert_eq!(p.step, StepType::FirewallRestrictPort);
    assert_eq!(p.words, ["8080", "10.0.0.0/8"]);
    assert_eq!(
        p.health,
        [
            HealthSpec::SshReconnect,
            HealthSpec::TcpConnect { port: 8080 }
        ]
    );
    assert_eq!(p.expected_closed_ports, [8080]);
    assert!(p.expected_stopped_units.is_empty());

    assert_eq!(plan("advice-only", "os_release"), Err(NoPlan::HumanOnly));
    for (id, key) in [
        ("account", "root"),
        ("account", "nobody"),
        ("account", "Guest"),
        ("port", "http"),
        ("port", "0"),
        ("port", "080"),
    ] {
        assert_eq!(plan(id, key), Err(NoPlan::ArgumentRefused), "{id} {key}");
    }
}

#[test]
fn profiles() {
    let library = Library::parse_area("accounts", PLAN_AREA).unwrap();
    let ids = |name| -> Option<Vec<String>> {
        library
            .profile(name)
            .map(|checks| checks.iter().map(|c| c.id().to_string()).collect())
    };
    assert_eq!(
        ids("strict").unwrap(),
        ["account", "advice-only", "password", "port"]
    );
    assert_eq!(
        ids("baseline").unwrap(),
        ["account", "advice-only", "password"]
    );
    assert_eq!(ids("custom"), None);
}

#[test]
fn library_files_are_areas() {
    let areas = fs::read_to_string(repo().join("crates/checks/src/areas.txt")).unwrap();
    let areas: Vec<&str> = areas.lines().collect();
    assert_eq!(areas.len(), 17);
    for entry in fs::read_dir(repo().join("checks-library")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap();
        assert!(
            areas.contains(&stem),
            "{}: not an area of areas.txt",
            path.display()
        );
    }
}

fn line(
    check: &str,
    state: library::State,
    reason: Option<&str>,
    items: &[&str],
    requirement: Option<&str>,
) -> CheckLine {
    CheckLine {
        check: check.to_string(),
        state,
        reason: reason.map(str::to_string),
        items: items.iter().map(|i| i.to_string()).collect(),
        requirement: requirement.map(str::to_string),
    }
}

fn cover(all: bool, items: &[&str]) -> Cover {
    Cover {
        all,
        items: items.iter().map(|i| i.to_string()).collect::<BTreeSet<_>>(),
    }
}

#[test]
fn lines_count_as_accepted() {
    let none = Covers::default();
    let empty = BTreeMap::new();
    let accepted = |l: &CheckLine, state: &BTreeMap<String, CheckLine>, covers: &Covers| {
        counts_as_accepted(l, state, covers)
    };
    assert!(accepted(
        &line("a", library::State::Clean, None, &[], None),
        &empty,
        &none
    ));
    for (state, reason) in [
        (library::State::CheckFailed, Some("read_failed")),
        (library::State::CheckFailed, Some("deadline")),
        (library::State::NotChecked, Some("scan_incomplete")),
        (library::State::NotChecked, Some("helper_too_old")),
        (library::State::Skipped, None),
    ] {
        assert!(
            !accepted(&line("a", state, reason, &[], None), &empty, &none),
            "{reason:?}"
        );
    }

    let finding = line(
        "a",
        library::State::Finding,
        None,
        &["guest", "admin"],
        None,
    );
    assert!(!accepted(&finding, &empty, &none));
    let mut covers = Covers::default();
    covers.insert("a", cover(false, &["guest", "admin", "pi"]));
    assert!(accepted(&finding, &empty, &covers));
    covers.insert("a", cover(false, &["guest"]));
    assert!(!accepted(&finding, &empty, &covers));
    assert_eq!(covers.get("a"), Some(&cover(false, &["guest"])));
    assert_eq!(covers.get("b"), None);
    covers.insert("b", cover(true, &[]));
    assert!(!accepted(&finding, &empty, &covers));
    // A finding with no items counts only under a cover of every item.
    let bare = line("a", library::State::Finding, None, &[], None);
    covers.insert("a", cover(false, &[]));
    assert!(!accepted(&bare, &empty, &covers));
    covers.insert("a", cover(true, &[]));
    assert!(accepted(&bare, &empty, &covers));
    assert!(accepted(&finding, &empty, &covers));

    // A requirement counts as its required check counts, along a chain.
    let needs = |check: &str, requirement: &str| {
        line(
            check,
            library::State::NotChecked,
            Some("requirement_not_met"),
            &[],
            Some(requirement),
        )
    };
    let state: BTreeMap<String, CheckLine> = [
        needs("b", "c"),
        line("c", library::State::Clean, None, &[], None),
        needs("d", "e"),
        line("e", library::State::Finding, None, &["guest"], None),
    ]
    .into_iter()
    .map(|l| (l.check.clone(), l))
    .collect();
    assert!(accepted(&needs("a", "b"), &state, &none));
    assert!(!accepted(&needs("a", "d"), &state, &none));
    let mut covers = Covers::default();
    covers.insert("e", cover(false, &["guest"]));
    assert!(accepted(&needs("a", "d"), &state, &covers));
    // A missing required line, and a missing requirement id.
    assert!(!accepted(&needs("a", "z"), &state, &none));
    let no_id = line(
        "a",
        library::State::NotChecked,
        Some("requirement_not_met"),
        &[],
        None,
    );
    assert!(!accepted(&no_id, &state, &none));
    // A cycle of stored lines ends.
    let cycle: BTreeMap<String, CheckLine> = [needs("x", "y"), needs("y", "x")]
        .into_iter()
        .map(|l| (l.check.clone(), l))
        .collect();
    assert!(!accepted(&needs("x", "y"), &cycle, &none));
    let own: BTreeMap<String, CheckLine> = [needs("x", "x")]
        .into_iter()
        .map(|l| (l.check.clone(), l))
        .collect();
    assert!(!accepted(&needs("x", "x"), &own, &none));
}
