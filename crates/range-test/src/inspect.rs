//! The check cases: `full-check`, `clean-target`, `host-key`, `helper-checksum` and `helper-fails`.
//! They run the checks of the gateway, read-only, against the planted and clean machines, and
//! check the JSON of `seawall --json check`. `full-check` also runs `seawall check` in its text
//! form: the `corr` comes first, and the exit status is the run's. The assertions are portable
//! functions over the JSON and the text, with unit tests. The cases are Linux only, as the range
//! is.

use std::collections::{BTreeMap, BTreeSet};

use checks::plants::{Plants, Role as PlantRole};
use checks::{Check, Library};
use serde_json::Value;

use crate::expected::strict_checks;
use crate::tools::{Distribution, Machine};

/// The checks of the library. A full check must give a line for each of them that runs on the release
/// of the machine ([`checks_on`]), no more.
pub const CHECKS: [&str; 325] = [
    "accounts-duplicate-name",
    "accounts-duplicate-uid",
    "accounts-empty-password",
    "accounts-encrypt-method",
    "accounts-existing-inactive",
    "accounts-existing-max-age",
    "accounts-existing-min-age",
    "accounts-gid-exists",
    "accounts-home-exists",
    "accounts-home-owner-mode",
    "accounts-inactive",
    "accounts-invalid-shell-locked",
    "accounts-last-change-past",
    "accounts-nologin-not-in-shells",
    "accounts-pass-max-days",
    "accounts-pass-min-days",
    "accounts-pass-warn-age",
    "accounts-password-shadowed",
    "accounts-root-gid0",
    "accounts-root-locked",
    "accounts-root-locked-or-set",
    "accounts-root-path",
    "accounts-root-umask",
    "accounts-shadow-group-empty",
    "accounts-shell-timeout",
    "accounts-system-no-shell",
    "accounts-uid0-only-root",
    "accounts-umask-login-defs",
    "at-allow-exists",
    "at-files-perms",
    "audit-active",
    "audit-admin-space-left-action",
    "audit-aide-audit-tools",
    "audit-aide-installed",
    "audit-aide-scheduled",
    "audit-backlog-limit",
    "audit-boot-enabled",
    "audit-conf-perms",
    "audit-disk-error-action",
    "audit-disk-full-action",
    "audit-installed",
    "audit-log-dir-perms",
    "audit-log-files-perms",
    "audit-max-log-file",
    "audit-max-log-file-action",
    "audit-rules-access",
    "audit-rules-cron",
    "audit-rules-delete",
    "audit-rules-identity",
    "audit-rules-immutable",
    "audit-rules-journal",
    "audit-rules-logins",
    "audit-rules-mac-policy",
    "audit-rules-modules",
    "audit-rules-mounts",
    "audit-rules-perm-mod",
    "audit-rules-perm-tools",
    "audit-rules-priv-standard",
    "audit-rules-session",
    "audit-rules-sudo-log",
    "audit-rules-sudoers",
    "audit-rules-system-locale",
    "audit-rules-time-change",
    "audit-space-left-action",
    "audit-tools-perms",
    "boot-apparmor-at-boot",
    "boot-apparmor-enforce",
    "boot-apparmor-installed",
    "boot-apparmor-no-unconfined",
    "boot-apt-authenticated",
    "boot-apt-remove-unused",
    "boot-auto-security-updates",
    "boot-banner-issue",
    "boot-banner-issue-net",
    "boot-banner-motd",
    "boot-console-lock-tool",
    "boot-core-dumps-limited",
    "boot-coredump-storage-off",
    "boot-fips-mode",
    "boot-grub-cfg-perms",
    "boot-grub-password",
    "boot-max-logins",
    "boot-os-supported",
    "cron-active",
    "cron-allow-exists",
    "cron-allow-perms",
    "cron-crontab-perms",
    "cron-d-perms",
    "cron-daily-perms",
    "cron-hourly-perms",
    "cron-monthly-perms",
    "cron-weekly-perms",
    "default-account-unlocked",
    "files-auth-log",
    "files-bin-dirs",
    "files-cloud-init-log",
    "files-group",
    "files-group-backup",
    "files-gshadow",
    "files-gshadow-backup",
    "files-hosts-equiv",
    "files-issue",
    "files-issue-net",
    "files-journal-dirs",
    "files-journal-files",
    "files-journalctl",
    "files-lib-dirs",
    "files-motd",
    "files-opasswd",
    "files-passwd",
    "files-passwd-backup",
    "files-shadow",
    "files-shadow-backup",
    "files-shells",
    "files-syslog",
    "files-tls-private-keys",
    "files-var-log-dir",
    "files-wtmp-btmp",
    "firewall-default-drop",
    "firewall-loopback-only-local",
    "firewall-one-manager",
    "firewall-open-ports-ruled",
    "firewall-seawall-tables-loaded",
    "firewall-ufw-rate-limit",
    "firewall-unexpected-listener",
    "groups-duplicate-gid",
    "groups-duplicate-name",
    "groups-gid0-only-root",
    "kmod-bluetooth-off",
    "kmod-cramfs-off",
    "kmod-dccp-off",
    "kmod-firewire-core-off",
    "kmod-freevxfs-off",
    "kmod-hfs-off",
    "kmod-hfsplus-off",
    "kmod-jffs2-off",
    "kmod-overlay-off",
    "kmod-rds-off",
    "kmod-sctp-off",
    "kmod-squashfs-off",
    "kmod-tipc-off",
    "kmod-udf-off",
    "kmod-usb-storage-off",
    "logging-forward-to-syslog",
    "logging-journal-remote-off",
    "logging-journald-active",
    "logging-journald-compress",
    "logging-journald-persistent",
    "logging-logrotate-present",
    "logging-remote-host",
    "logging-rsyslog-active",
    "logging-rsyslog-file-mode",
    "logging-rsyslog-no-listen",
    "management-port-public",
    "mount-dev-shm-nodev",
    "mount-dev-shm-noexec",
    "mount-dev-shm-nosuid",
    "mount-dev-shm-separate",
    "mount-home-nodev",
    "mount-home-nosuid",
    "mount-home-separate",
    "mount-tmp-nodev",
    "mount-tmp-noexec",
    "mount-tmp-nosuid",
    "mount-tmp-separate",
    "mount-var-log-audit-nodev",
    "mount-var-log-audit-noexec",
    "mount-var-log-audit-nosuid",
    "mount-var-log-audit-separate",
    "mount-var-log-nodev",
    "mount-var-log-noexec",
    "mount-var-log-nosuid",
    "mount-var-log-separate",
    "mount-var-nodev",
    "mount-var-nosuid",
    "mount-var-separate",
    "mount-var-tmp-nodev",
    "mount-var-tmp-noexec",
    "mount-var-tmp-nosuid",
    "mount-var-tmp-separate",
    "package-below-fixed",
    "package-ftp-client-absent",
    "package-ldap-client-absent",
    "package-nis-client-absent",
    "package-prelink-absent",
    "package-rsh-client-absent",
    "package-talk-absent",
    "package-telnet-client-absent",
    "pam-faildelay",
    "pam-faillock-audit",
    "pam-faillock-deny",
    "pam-faillock-interval",
    "pam-faillock-present",
    "pam-faillock-root",
    "pam-faillock-unlock-time",
    "pam-lastlog",
    "pam-nullok-off",
    "pam-pwhistory-present",
    "pam-pwquality-classes",
    "pam-pwquality-dictcheck",
    "pam-pwquality-difok",
    "pam-pwquality-enforcing",
    "pam-pwquality-maxrepeat",
    "pam-pwquality-maxsequence",
    "pam-pwquality-minlen",
    "pam-pwquality-present",
    "pam-pwquality-root",
    "pam-unix-present",
    "pam-unix-strong-hash",
    "service-apport-off",
    "service-autofs-off",
    "service-avahi-off",
    "service-bluetooth-off",
    "service-ctrl-alt-del-off",
    "service-cups-off",
    "service-dhcp-server-off",
    "service-dns-server-off",
    "service-dnsmasq-off",
    "service-failed-units",
    "service-ftp-server-off",
    "service-inetd-off",
    "service-kdump-off",
    "service-ldap-server-off",
    "service-mail-imap-off",
    "service-mta-local-only",
    "service-nfs-server-off",
    "service-nis-server-off",
    "service-restart-loop",
    "service-rpcbind-off",
    "service-rsync-server-off",
    "service-samba-off",
    "service-snmp-off",
    "service-ssh-active",
    "service-telnet-server-off",
    "service-tftp-server-off",
    "service-web-proxy-off",
    "service-web-server-off",
    "service-x-display-manager-off",
    "ssh-access-limited",
    "ssh-banner",
    "ssh-ciphers-fips",
    "ssh-ciphers-no-weak",
    "ssh-client-alive-count",
    "ssh-client-alive-interval",
    "ssh-client-ciphers-fips",
    "ssh-client-macs-fips",
    "ssh-config-perms",
    "ssh-dropin-perms",
    "ssh-empty-passwords-off",
    "ssh-gssapi-off",
    "ssh-host-private-keys",
    "ssh-host-public-keys",
    "ssh-hostbased-off",
    "ssh-ignore-rhosts",
    "ssh-kex-fips",
    "ssh-kex-no-weak",
    "ssh-log-level",
    "ssh-login-grace-time",
    "ssh-macs-fips",
    "ssh-macs-no-weak",
    "ssh-match-overrides",
    "ssh-max-auth-tries",
    "ssh-max-sessions",
    "ssh-max-startups",
    "ssh-password-login",
    "ssh-pubkey-auth",
    "ssh-root-login-off",
    "ssh-tcp-forwarding-off",
    "ssh-use-pam",
    "ssh-user-environment-off",
    "ssh-x11-forwarding-off",
    "ssh-x11-localhost",
    "su-restricted",
    "sudo-all-rules-listed",
    "sudo-installed",
    "sudo-logfile",
    "sudo-no-authenticate",
    "sudo-nopasswd-rules",
    "sudo-timestamp-timeout",
    "sudo-use-pty",
    "sudoers-dropin-perms",
    "sudoers-perms",
    "sysctl-aslr-full",
    "sysctl-bpf-jit-harden",
    "sysctl-dmesg-restrict",
    "sysctl-icmp-bogus-ignored",
    "sysctl-icmp-broadcasts-ignored",
    "sysctl-ipv4-all-accept-redirects-off",
    "sysctl-ipv4-all-log-martians",
    "sysctl-ipv4-all-rp-filter",
    "sysctl-ipv4-all-secure-redirects-off",
    "sysctl-ipv4-all-send-redirects-off",
    "sysctl-ipv4-all-source-route-off",
    "sysctl-ipv4-default-accept-redirects-off",
    "sysctl-ipv4-default-log-martians",
    "sysctl-ipv4-default-rp-filter",
    "sysctl-ipv4-default-secure-redirects-off",
    "sysctl-ipv4-default-send-redirects-off",
    "sysctl-ipv4-default-source-route-off",
    "sysctl-ipv4-forwarding-off",
    "sysctl-ipv6-all-accept-ra-off",
    "sysctl-ipv6-all-accept-redirects-off",
    "sysctl-ipv6-all-source-route-off",
    "sysctl-ipv6-default-accept-ra-off",
    "sysctl-ipv6-default-accept-redirects-off",
    "sysctl-ipv6-default-source-route-off",
    "sysctl-ipv6-forwarding-off",
    "sysctl-kexec-off",
    "sysctl-kptr-restrict",
    "sysctl-protected-fifos",
    "sysctl-protected-hardlinks",
    "sysctl-protected-regular",
    "sysctl-protected-symlinks",
    "sysctl-ptrace-scope",
    "sysctl-suid-dumpable-off",
    "sysctl-sysrq-off",
    "sysctl-tcp-syncookies",
    "sysctl-unprivileged-bpf-off",
    "time-chrony-maxpoll",
    "time-chrony-user",
    "time-daemon-active",
    "time-one-daemon",
    "time-rtc-utc",
    "time-servers-set",
    "time-synchronised",
];

/// The checks that the range cannot plant (`not_on_range` in `range/plants.toml`), but those of
/// [`NEVER_CLEAN`]. They are `clean` on a planted machine too.
pub const NOT_PLANTED: [&str; 10] = [
    "accounts-root-gid0",
    "accounts-root-locked-or-set",
    "boot-apparmor-at-boot",
    "boot-apparmor-installed",
    "logging-journald-active",
    "mount-dev-shm-separate",
    "pam-unix-present",
    "service-ssh-active",
    "ssh-pubkey-auth",
    "sudo-installed",
];

/// The checks that only a variant of `range/plants.toml` plants. They are `clean` on a planted
/// machine that runs no variant.
pub const VARIANT_ONLY: [&str; 17] = [
    "audit-active",
    "audit-aide-installed",
    "audit-installed",
    "boot-os-supported",
    "cron-allow-exists",
    "firewall-one-manager",
    "firewall-ufw-rate-limit",
    "mount-home-separate",
    "mount-tmp-separate",
    "mount-var-log-audit-separate",
    "mount-var-log-separate",
    "mount-var-separate",
    "mount-var-tmp-separate",
    "pam-faillock-present",
    "pam-pwquality-present",
    "time-chrony-maxpoll",
    "time-one-daemon",
];

/// The checks with `not_on_range` that no range machine can pass. They are a `finding` on a clean
/// machine too, and only `strict` has them, so a clean machine passes `baseline`.
pub const NEVER_CLEAN: [&str; 3] = [
    "audit-backlog-limit",
    "audit-boot-enabled",
    "boot-fips-mode",
];

/// The state of a check on a clean machine.
fn clean_state(check: &str) -> Want {
    if NEVER_CLEAN.contains(&check) {
        ("finding", None)
    } else {
        ("clean", None)
    }
}

/// The state of a check on a planted machine that runs no variant.
fn planted_state(check: &str) -> Want {
    if NOT_PLANTED.contains(&check) || VARIANT_ONLY.contains(&check) {
        ("clean", None)
    } else {
        ("finding", None)
    }
}

/// Whether the text is a fingerprint: 64 lower-case hexadecimal digits.
fn is_fingerprint(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether the value is a fingerprint in a string.
fn fingerprint(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(is_fingerprint)
}

/// A response that names the first 300 bytes of the JSON.
fn short(out: &Value) -> String {
    let text = out.to_string();
    text.chars().take(300).collect()
}

/// The response has a fingerprint.
pub fn has_fingerprint(out: &Value) -> Result<(), String> {
    if fingerprint(out.get("fingerprint")) {
        Ok(())
    } else {
        Err(format!("the response has no fingerprint: {}", short(out)))
    }
}

/// The response is `ok` and has a fingerprint.
pub fn response_ok(out: &Value) -> Result<(), String> {
    if out.get("ok") != Some(&Value::Bool(true)) {
        return Err(format!("ok is not true: {}", short(out)));
    }
    has_fingerprint(out)
}

/// The `lines` array of the response.
pub fn lines(out: &Value) -> Result<&Vec<Value>, String> {
    out.get("lines")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("the response has no lines array: {}", short(out)))
}

fn text<'a>(line: &'a Value, key: &str) -> Option<&'a str> {
    line.get(key).and_then(Value::as_str)
}

/// The check ids of the lines of the target.
pub fn check_ids(out: &Value, target: &str) -> Result<BTreeSet<String>, String> {
    Ok(lines(out)?
        .iter()
        .filter(|l| text(l, "target") == Some(target))
        .filter_map(|l| text(l, "check"))
        .map(str::to_string)
        .collect())
}

/// What a line must hold: its state and its reason, or none.
pub type Want = (&'static str, Option<&'static str>);

/// The checks of [`CHECKS`] that a machine of this distribution has a line for: all but those that
/// the library leaves out for its release. A check that is missing from the library stays in, so its
/// missing line is an error.
pub fn checks_on(distribution: Distribution) -> Result<BTreeSet<String>, String> {
    let library = Library::built_in().map_err(|e| e.to_string())?;
    let there = strict_checks(&library, distribution);
    Ok(CHECKS
        .into_iter()
        .filter(|id| there.contains(*id) || library.check(id).is_none())
        .map(str::to_string)
        .collect())
}

/// One line for each check of each target of `targets`, and no other line, each with a
/// fingerprint and the state and reason that `want(target, check)` gives. Returns the lines by
/// (target, check). An error names each line with another state or reason.
pub fn check_lines(
    out: &Value,
    targets: &BTreeMap<&str, BTreeSet<String>>,
    want: &dyn Fn(&str, &str) -> Want,
) -> Result<BTreeMap<(String, String), Value>, String> {
    let lines = lines(out)?;
    let wanted: usize = targets.values().map(BTreeSet::len).sum();
    if lines.len() != wanted {
        return Err(format!("{} lines, not {wanted}", lines.len()));
    }
    let mut seen = BTreeMap::new();
    let mut wrong = Vec::new();
    for line in lines {
        let (Some(target), Some(check)) = (text(line, "target"), text(line, "check")) else {
            return Err(format!("an unexpected line: {line}"));
        };
        if !targets.get(target).is_some_and(|c| c.contains(check)) {
            return Err(format!("an unexpected line: {line}"));
        }
        let key = (target.to_string(), check.to_string());
        if seen.contains_key(&key) {
            return Err(format!("a second line for {target} {check}"));
        }
        if !fingerprint(line.get("fingerprint")) {
            return Err(format!("no fingerprint: {line}"));
        }
        let (state, reason) = want(target, check);
        let got_state = line.get("state").and_then(Value::as_str);
        let got_reason = line.get("reason").and_then(Value::as_str);
        if got_state != Some(state) {
            wrong.push(format!(
                "{target} {check} is {got_state:?}, not {state}: {}",
                evidence(line)
            ));
        } else if got_reason != reason
            || (reason.is_none() && !line.get("reason").is_none_or(Value::is_null))
        {
            wrong.push(format!(
                "{target} {check} has reason {:?}, not {reason:?}: {}",
                line.get("reason"),
                evidence(line)
            ));
        }
        seen.insert(key, line.clone());
    }
    if wrong.is_empty() {
        Ok(seen)
    } else {
        Err(wrong.join("\n"))
    }
}

/// The most characters of the items, and of the details, in a message.
const MAX_EVIDENCE: usize = 1000;

/// What a line says about its state, such as the port of a finding: its items, its reason and the
/// details of its results.
fn evidence(line: &Value) -> String {
    let cut = |text: String| match text.char_indices().nth(MAX_EVIDENCE) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text,
    };
    let details: Vec<&Value> = line
        .get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|result| result.get("detail").filter(|d| !d.is_null()))
        .collect();
    format!(
        "items {}, reason {}, details {}",
        cut(line.get("items").unwrap_or(&Value::Null).to_string()),
        line.get("reason").unwrap_or(&Value::Null),
        cut(serde_json::json!(details).to_string())
    )
}

/// The check ids of the lines of a target, which must be the [`checks_on`] its distribution.
pub fn library_checks(
    out: &Value,
    target: &str,
    distribution: Distribution,
) -> Result<BTreeSet<String>, String> {
    let ids = check_ids(out, target)?;
    let want = checks_on(distribution)?;
    if ids != want {
        let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
            a.difference(b).cloned().collect::<Vec<_>>().join(", ")
        };
        return Err(format!(
            "the checks of {target} are not those of its release: missing [{}], not wanted [{}]",
            only(&want, &ids),
            only(&ids, &want)
        ));
    }
    Ok(ids)
}

/// `full-check`: every check is `finding` on each planted machine, but `clean` for the checks of
/// [`NOT_PLANTED`] and [`VARIANT_ONLY`]. It is `clean` on each clean machine, but `finding` for the
/// checks of [`NEVER_CLEAN`]. Each machine has a line for exactly the [`checks_on`] its distribution.
pub fn full_check(
    out: &Value,
    planted: &[(&str, Distribution)],
    clean: &[(&str, Distribution)],
) -> Result<(), String> {
    response_ok(out)?;
    if clean.is_empty() {
        return Err("no clean machine".to_string());
    }
    let mut targets = BTreeMap::new();
    for (target, distribution) in clean.iter().chain(planted) {
        targets.insert(*target, library_checks(out, target, *distribution)?);
    }
    check_lines(out, &targets, &|t, c| {
        if planted.iter().any(|(name, _)| *name == t) {
            planted_state(c)
        } else {
            clean_state(c)
        }
    })?;
    Ok(())
}

/// The names of the `targets` array of the response, in its order. They must be the planted and
/// clean machines, each exactly once.
fn target_names<'a>(
    out: &'a Value,
    planted: &[&str],
    clean: &[&str],
) -> Result<Vec<&'a str>, String> {
    let names: Vec<&str> = out
        .get("targets")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("the response has no targets array: {}", short(out)))?
        .iter()
        .map(|t| text(t, "target").ok_or_else(|| format!("a target with no name: {t}")))
        .collect::<Result<_, _>>()?;
    let mut got = names.clone();
    got.sort_unstable();
    let mut want: Vec<&str> = planted.iter().chain(clean).copied().collect();
    want.sort_unstable();
    if got != want {
        return Err(format!("the targets are {got:?}, not {want:?}"));
    }
    Ok(names)
}

/// The line of the text form on the checks of the library that have no rule for the release of the
/// target, or `None` when it has every check.
fn without_rule(library: &Library, target: &str, distribution: Distribution) -> Option<String> {
    let checks = match library.without_rule(distribution.machines_value()) {
        0 => return None,
        1 => "1 check of the library has".to_string(),
        number => format!("{number} checks of the library have"),
    };
    Some(format!("{target} {checks} no rule for this release"))
}

/// `full-check`: the text form of `seawall check` prints the `corr` of its run, a line for each
/// target, with the line of [`without_rule`] after it when there is one, the check lines of the JSON
/// response `out` and a fingerprint, in this order and nothing else. Returns the `corr`.
pub fn check_text(
    stdout: &str,
    library: &Library,
    planted: &[(&str, Distribution)],
    clean: &[(&str, Distribution)],
    out: &Value,
) -> Result<String, String> {
    let distributions: BTreeMap<&str, Distribution> =
        planted.iter().chain(clean).copied().collect();
    let [planted, clean] =
        [planted, clean].map(|machines| machines.iter().map(|(name, _)| *name).collect::<Vec<_>>());
    let targets = target_names(out, &planted, &clean)?;
    let mut got = stdout.lines();
    let mut next = |want: &str| {
        got.next()
            .ok_or_else(|| format!("the text ends before {want}"))
    };
    let first = next("`run: <corr>`")?;
    let corr = first
        .strip_prefix("run: ")
        .filter(|c| !c.is_empty() && !c.contains(char::is_whitespace))
        .ok_or_else(|| format!("the first line is {first:?}, not `run: <corr>`"))?;
    for target in targets {
        let want = format!("{target} strict ");
        let line = next(&format!("the line of {target}"))?;
        if !line.starts_with(&want) {
            return Err(format!("a line is {line:?}, not `{want}...`"));
        }
        if let Some(want) = without_rule(library, target, distributions[target]) {
            let line = next(&format!("`{want}`"))?;
            if line != want {
                return Err(format!("a line is {line:?}, not `{want}`"));
            }
        }
    }
    for entry in lines(out)? {
        let (Some(target), Some(check), Some(state)) = (
            text(entry, "target"),
            text(entry, "check"),
            text(entry, "state"),
        ) else {
            return Err(format!("an unexpected line: {entry}"));
        };
        let want = format!("{target} {check} {state}");
        let line = next(&format!("`{want}`"))?;
        if line != want {
            return Err(format!("a line is {line:?}, not `{want}`"));
        }
    }
    let last = next("the fingerprint")?;
    if !last
        .strip_prefix("fingerprint: ")
        .is_some_and(is_fingerprint)
    {
        return Err(format!("a line is {last:?}, not `fingerprint: <64 hex>`"));
    }
    if let Some(line) = got.next() {
        return Err(format!("a line after the fingerprint: {line:?}"));
    }
    Ok(corr.to_string())
}

/// `full-check`: `status --run <corr>` gives the run of the text form: its `corr`, `complete`,
/// and the exit status of the command as `exit`.
pub fn check_run(out: &Value, corr: &str, exit: i32) -> Result<(), String> {
    if text(out, "corr") != Some(corr) {
        return Err(format!("the corr is {:?}, not {corr}", out.get("corr")));
    }
    if text(out, "state") != Some("complete") {
        return Err(format!(
            "the run {corr} is {:?}, not complete",
            out.get("state")
        ));
    }
    if out.get("exit").and_then(Value::as_i64) != Some(i64::from(exit)) {
        return Err(format!(
            "the exit of the run {corr} is {:?}, and the command exited {exit}",
            out.get("exit")
        ));
    }
    Ok(())
}

/// `clean-target`: the lines are those of the checks of `baseline` and of the checks that they require,
/// which can be of `strict` only. Each is `clean` on the clean machine.
pub fn clean_target(out: &Value, clean: &str) -> Result<(), String> {
    response_ok(out)?;
    let library = Library::built_in().map_err(|e| e.to_string())?;
    let baseline = library
        .profile("baseline")
        .ok_or("the library has no baseline")?;
    let checks = baseline
        .iter()
        .flat_map(|c| c.requires().iter().map(String::as_str).chain([c.id()]))
        .map(str::to_string)
        .collect();
    let targets = BTreeMap::from([(clean, checks)]);
    check_lines(out, &targets, &|_, _| ("clean", None))?;
    Ok(())
}

/// One `refused` line for the target, with no check and the reason.
pub fn refused(out: &Value, target: &str, reason: &str) -> Result<(), String> {
    response_ok(out)?;
    let lines = lines(out)?;
    let [line] = lines.as_slice() else {
        return Err(format!("not one line: {}", short(out)));
    };
    if text(line, "target") != Some(target) {
        return Err(format!(
            "the line is for {:?}, not {target}",
            line.get("target")
        ));
    }
    if !line.get("check").is_some_and(Value::is_null) {
        return Err(format!("the check is {:?}, not null", line.get("check")));
    }
    if text(line, "state") != Some("refused") {
        return Err(format!("the state is {:?}, not refused", line.get("state")));
    }
    if text(line, "reason") != Some(reason) {
        return Err(format!(
            "the reason is {:?}, not {reason}",
            line.get("reason")
        ));
    }
    Ok(())
}

/// The package that `helper-fails` names in the changed copy of `packages.toml`.
pub const BROKEN_PACKAGE: &str = "seawall-range-broken";

/// `helper-fails`: on the machine, `package-below-fixed` is `check_failed` with `read_failed`, its one
/// result for [`BROKEN_PACKAGE`] has `read_reason` `cannot_read`, and every other check has its
/// state of `full-check`.
pub fn helper_fails(out: &Value, machine: &str, distribution: Distribution) -> Result<(), String> {
    response_ok(out)?;
    let targets = BTreeMap::from([(machine, checks_on(distribution)?)]);
    let lines = check_lines(out, &targets, &|_, c| {
        if c == "package-below-fixed" {
            ("check_failed", Some("read_failed"))
        } else {
            planted_state(c)
        }
    })?;
    let line = &lines[&(machine.to_string(), "package-below-fixed".to_string())];
    let results = line
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let broken: Vec<&Value> = results
        .iter()
        .filter(|r| text(r, "argument") == Some(BROKEN_PACKAGE))
        .collect();
    let [one] = broken.as_slice() else {
        return Err(format!(
            "no single result for {BROKEN_PACKAGE}: {}",
            Value::from(results.clone())
        ));
    };
    if text(one, "read_reason") != Some("cannot_read") {
        return Err(format!(
            "read_reason is {:?}, not cannot_read",
            one.get("read_reason")
        ));
    }
    Ok(())
}

/// The machine of `helper-fails` and of the timed run of `fix-closes`. `range/provision.sh` leaves `seawall-range-broken`
/// half-installed on it.
pub const DEBIAN_PLANTED: &str = "debian-planted";

/// Whether `helper-fails` and the timed run of `fix-closes` run. They are left out only when Debian 13 is not one of
/// the chosen distributions. With Debian 13 chosen, a machines file without its [`DEBIAN_PLANTED`] is
/// an error.
pub fn runs_on_debian_planted(
    machines: &[Machine],
    chosen: &[Distribution],
) -> Result<bool, String> {
    let debian = Distribution::Debian13;
    if !chosen.contains(&debian) {
        return Ok(false);
    }
    if machines
        .iter()
        .any(|m| m.name == DEBIAN_PLANTED && m.distribution == debian)
    {
        Ok(true)
    } else {
        Err(format!(
            "the machines file has no machine {DEBIAN_PLANTED} of {}",
            debian.flag()
        ))
    }
}

/// What [`detect`] expects of the machines of one distribution, from `range/plants.toml`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Expected {
    /// The checks that the base plants plant: `finding` on the planted machine and `clean` on
    /// the clean one.
    pub planted: BTreeSet<String>,
    /// The checks that the range cannot plant (`not_on_range`): one line, in any state.
    pub not_on_range: BTreeSet<String>,
    /// The checks that each check requires, for the message of `requirement_not_met`.
    pub requires: BTreeMap<String, Vec<String>>,
}

/// The expectation for a distribution, such as `debian 13`. A distribution with no base plant is
/// an error, so the case never passes on nothing.
pub fn expected_of(
    plants: &Plants,
    library: &Library,
    distribution: &str,
) -> Result<Expected, String> {
    let planted: BTreeSet<String> = plants
        .selected(PlantRole::Planted, distribution, None)
        .map_err(|e| e.message().to_string())?
        .into_iter()
        .map(|(plant, _)| plant.check().to_string())
        .collect();
    if planted.is_empty() {
        return Err(format!("no check is planted on {distribution}"));
    }
    let not_on_range: BTreeSet<String> = plants
        .plants()
        .iter()
        .filter(|p| p.not_on_range().is_some())
        .filter(|p| p.distributions().iter().any(|d| d == distribution))
        .map(|p| p.check().to_string())
        .collect();
    let requires = planted
        .iter()
        .filter_map(|id| library.check(id))
        .map(|c: &Check| (c.id().to_string(), c.requires().to_vec()))
        .collect();
    Ok(Expected {
        planted,
        not_on_range,
        requires,
    })
}

/// One machine of [`detect`].
pub struct Detected<'a> {
    pub machine: &'a str,
    /// Whether the machine is the planted one of its distribution, or the clean one.
    pub planted: bool,
    pub expected: &'a Expected,
}

/// The rules of `range/plants.toml` for the answer of `full-check`: each machine has exactly one line for each
/// check of its expectation and no other line. A planted check is `finding` on the planted machine and `clean` on the clean one, with
/// no reason. The state of a check that the range cannot plant is not looked at.
pub fn detect(out: &Value, machines: &[Detected]) -> Result<(), String> {
    response_ok(out)?;
    let mut seen: BTreeMap<(&str, &str), &Value> = BTreeMap::new();
    for line in lines(out)? {
        let (Some(target), Some(check)) = (text(line, "target"), text(line, "check")) else {
            return Err(format!("an unexpected line: {line}"));
        };
        let Some(machine) = machines.iter().find(|m| m.machine == target) else {
            return Err(format!("an unexpected line: {line}"));
        };
        let expected = machine.expected;
        if !expected.planted.contains(check) && !expected.not_on_range.contains(check) {
            return Err(format!(
                "{target} has a line for {check}, which has no plant for its distribution"
            ));
        }
        if !fingerprint(line.get("fingerprint")) {
            return Err(format!("no fingerprint: {line}"));
        }
        if seen.insert((target, check), line).is_some() {
            return Err(format!("a second line for {target} {check}"));
        }
    }
    for machine in machines {
        let (target, expected) = (machine.machine, machine.expected);
        for check in expected.planted.iter().chain(&expected.not_on_range) {
            if !seen.contains_key(&(target, check.as_str())) {
                return Err(format!("no line for {target} {check}"));
            }
        }
        let want = if machine.planted { "finding" } else { "clean" };
        for check in &expected.planted {
            let line = seen[&(target, check.as_str())];
            let (state, reason) = (text(line, "state"), text(line, "reason"));
            if state == Some(want) && line.get("reason").is_none_or(Value::is_null) {
                continue;
            }
            let mut message =
                format!("{target} {check} is {state:?} with reason {reason:?}, not {want}");
            if reason == Some("requirement_not_met") {
                // A response line does not name the requirement, so the library does.
                let unmet: Vec<&str> = expected
                    .requires
                    .get(check)
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
                    .filter(|id| {
                        seen.get(&(target, *id))
                            .is_none_or(|l| text(l, "state") != Some("clean"))
                    })
                    .collect();
                message.push_str(&format!(
                    ": its requirement {} is not clean on the base planted machine",
                    unmet.join(", ")
                ));
            }
            return Err(message);
        }
    }
    Ok(())
}

/// `full-check`: judges one answer of `seawall check` by both sources of what a machine must show, the lists of
/// this file ([`full_check`]) and `range/plants.toml` ([`detect`]). The error has what each of the two found. Each
/// chosen distribution must have a planted and a clean machine, so that no distribution is left out.
pub fn judge_full_check(
    out: &Value,
    plants: &Plants,
    library: &Library,
    chosen: &[Distribution],
    planted: &[(&str, Distribution)],
    clean: &[(&str, Distribution)],
) -> Result<(), String> {
    let mut expected = Vec::new();
    for distribution in chosen {
        for (role, machines) in [("planted", planted), ("clean", clean)] {
            if !machines.iter().any(|(_, d)| d == distribution) {
                return Err(format!(
                    "the machines file has no {role} machine of {}",
                    distribution.flag()
                ));
            }
        }
        let states = expected_of(plants, library, distribution.machines_value())?;
        expected.push((*distribution, states));
    }
    let mut machines = Vec::new();
    for (list, planted) in [(planted, true), (clean, false)] {
        for (machine, distribution) in list {
            let Some((_, expected)) = expected.iter().find(|(d, _)| d == distribution) else {
                return Err(format!("{machine} is of no chosen distribution"));
            };
            machines.push(Detected {
                machine,
                planted,
                expected,
            });
        }
    }
    let by_plants = detect(out, &machines).map_err(|e| format!("by range/plants.toml: {e}"));
    crate::expected::both(full_check(out, planted, clean), by_plants, "\n")
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The check cases on the range.

    use checks::Library;
    use checks::plants::Plants;

    use super::DEBIAN_PLANTED;
    use crate::agent::Agent;
    use crate::linux::admin_socket;
    use crate::tools::{
        Ctx, Distribution, GatewaySpec, Outcome, Record, Role, head, swap_host_key,
    };
    use crate::with_put_back;

    fn borrowed(machines: &[(String, Distribution)]) -> Vec<(&str, Distribution)> {
        machines.iter().map(|(n, d)| (n.as_str(), *d)).collect()
    }

    /// `full-check`: `seawall check` of the planted and clean machines of the chosen
    /// distributions exits 1, with the states of [`judge_full_check`](super::judge_full_check).
    /// It names the profile `strict`. A second run takes the default profile of the range, which must be the same.
    /// That run is in the text form. It prints its `corr` first, then the same states, and exits
    /// with the `exit` that `status --run <corr>` gives. The case prints that text and its times,
    /// and does not check the times.
    pub fn full_check(ctx: &mut Ctx) -> Result<Outcome, String> {
        let of = |role| -> Vec<(String, Distribution)> {
            let machines = ctx.of(&[role]);
            let named = machines.iter().map(|m| (m.name.clone(), m.distribution));
            named.collect()
        };
        let (planted, clean) = (of(Role::Planted), of(Role::Clean));
        let host = ctx.target_host.clone();
        let picks: Vec<(&str, &str)> = planted
            .iter()
            .chain(&clean)
            .map(|(n, _)| (n.as_str(), host.as_str()))
            .collect();
        let scope = ctx.write_scope("full-check", &picks)?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let library = Library::built_in().map_err(|e| e.to_string())?;
        let path = ctx.places.tree.join("range/plants.toml");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let plants = Plants::parse(&text, &library)
            .map_err(|e| format!("range/plants.toml: {}", e.message()))?;
        let out = ctx.seawall(&["check", "--profile", "strict"])?;
        out.expect_exit(&[1])?;
        let (planted, clean) = (borrowed(&planted), borrowed(&clean));
        super::judge_full_check(&out.json, &plants, &library, &ctx.chosen, &planted, &clean)?;

        let call = ctx.seawall_text(&["check"])?;
        call.out.expect_exit(&[1])?;
        let text = String::from_utf8_lossy(&call.out.stdout);
        // A refusal of the gateway also exits 1, with its reason on the standard error only.
        let failed = |e: String| {
            format!(
                "the text form: {e}. Its standard output: {:?}. Its standard error: {:?}",
                head(&call.out.stdout, 2000),
                head(&call.out.stderr, 500)
            )
        };
        let corr =
            super::check_text(&text, &library, &planted, &clean, &out.json).map_err(failed)?;
        let status = ctx.seawall(&["status", "--run", &corr])?;
        status.expect_exit(&[call.out.exit])?;
        super::check_run(&status.json, &corr, call.out.exit).map_err(failed)?;
        for line in text.lines() {
            println!("range-test: full-check: {line}");
        }
        println!(
            "range-test: full-check: the first line came after {:.1} s, exit {} after {:.1} s",
            call.first_line.as_secs_f64(),
            call.out.exit,
            call.ended.as_secs_f64()
        );
        Ok(Outcome::Done)
    }

    /// `clean-target`: `seawall check --target` of the clean machine of the first chosen
    /// distribution, with the profile `baseline`, exits 0 with every check `clean`. The default
    /// profile of the range is `strict`, which has the checks of [`super::NEVER_CLEAN`].
    pub fn clean_target(ctx: &mut Ctx) -> Result<Outcome, String> {
        let clean = ctx.first(Role::Clean)?.name.clone();
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("clean-target", &[(&clean, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", &clean, "--profile", "baseline"])?;
        out.expect_exit(&[0])?;
        super::clean_target(&out.json, &clean)?;
        Ok(Outcome::Done)
    }

    /// `host-key`: a scope file that pins the clean machine's host key for the planted machine
    /// of the first chosen distribution: `refused` with `host_key_mismatch`.
    pub fn host_key(ctx: &mut Ctx) -> Result<Outcome, String> {
        let planted = ctx.first(Role::Planted)?.name.clone();
        let clean = ctx.first(Role::Clean)?.name.clone();
        let host = ctx.target_host.clone();
        let text =
            crate::tools::scratch_scope(&ctx.scope_text, &[(&planted, &host), (&clean, &host)])?;
        let text = swap_host_key(&text, &planted, &clean)?;
        let scope = ctx.write_scope_text("host-key", &text)?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", &planted])?;
        out.expect_exit(&[1])?;
        super::refused(&out.json, &planted, "host_key_mismatch")?;
        Ok(Outcome::Done)
    }

    /// The helper of a machine.
    const HELPER: &str = "/usr/local/sbin/seawall-helper";

    /// The machine's own helper while [`helper_checksum`] has another file in its place.
    const FIRST_HELPER: &str = "/usr/local/sbin/seawall-helper.range-first";

    /// Puts a copy of the helper with one more byte in its place: `sh -c <this> sh <helper> <first>`.
    /// The first file keeps its inode under the name `<first>`, and the copy takes the place with one
    /// rename, so no half-written file is ever the helper.
    const CHANGE_HELPER: &str = r#"set -e
new=$1.range-changed
/usr/bin/cp -p "$1" "$new"
printf x >>"$new"
/usr/bin/ln "$1" "$2"
/usr/bin/mv -f "$new" "$1"
"#;

    /// Puts the first file back, also after a [`CHANGE_HELPER`] that ended early.
    const RESTORE_HELPER: &str = r#"set -e
/usr/bin/rm -f "$1.range-changed"
if [ -e "$2" ]; then /usr/bin/mv -f "$2" "$1"; fi
"#;

    /// Runs one of the two scripts on the machine.
    async fn helper_script(agent: &mut Agent, machine: &str, script: &str) -> Result<(), String> {
        let args = ["-c", script, "sh", HELPER, FIRST_HELPER];
        let run = agent.exec("/bin/sh", &args).await?;
        if run.exit != 0 {
            return Err(format!(
                "{machine}: the script on {HELPER} exited {}: {}",
                run.exit,
                head(&run.stderr, 300)
            ));
        }
        Ok(())
    }

    /// The line of `sha256sum` for the helper of the machine.
    async fn helper_sum(agent: &mut Agent, machine: &str) -> Result<Vec<u8>, String> {
        let run = agent.exec("/usr/bin/sha256sum", &[HELPER]).await?;
        if run.exit != 0 {
            return Err(format!(
                "{machine}: sha256sum {HELPER} exited {}: {}",
                run.exit,
                head(&run.stderr, 300)
            ));
        }
        Ok(run.stdout)
    }

    /// `helper-checksum`: with one more byte in the helper of the clean machine of the first chosen
    /// distribution, the gateway of the tree refuses that machine with `helper_checksum_mismatch`.
    /// The case puts the first file back also after a failure.
    pub async fn helper_checksum(ctx: &mut Ctx) -> Result<Outcome, String> {
        let clean = ctx.first(Role::Clean)?.name.clone();
        let mut agent = Agent::connect(&admin_socket(&ctx.run, &clean)?, &clean).await?;
        let left = agent.exec("/usr/bin/test", &["-e", FIRST_HELPER]).await?;
        if left.exit != 1 {
            return Err(format!(
                "{clean}: {FIRST_HELPER} exists: an earlier run did not put the helper back. Move \
                 it to {HELPER}, or start a new range"
            ));
        }
        let first = helper_sum(&mut agent, &clean).await?;
        let result = match helper_script(&mut agent, &clean, CHANGE_HELPER).await {
            Ok(()) => refuses_the_helper(ctx, &clean),
            Err(e) => Err(e),
        };
        let mut put_back = helper_script(&mut agent, &clean, RESTORE_HELPER).await;
        if put_back.is_ok() {
            put_back = match helper_sum(&mut agent, &clean).await {
                Ok(now) if now == first => Ok(()),
                Ok(_) => Err(format!("{clean}: {HELPER} is not the first file")),
                Err(e) => Err(e),
            };
        }
        with_put_back(result, put_back)?;
        Ok(Outcome::Done)
    }

    /// The gateway of the tree refuses the machine with `helper_checksum_mismatch`.
    fn refuses_the_helper(ctx: &mut Ctx, clean: &str) -> Result<(), String> {
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("helper-checksum", &[(clean, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", clean])?;
        out.expect_exit(&[1])?;
        super::refused(&out.json, clean, "helper_checksum_mismatch")
    }

    /// `helper-fails`: the gateway whose package check names `seawall-range-broken` gets
    /// `check_failed` on [`DEBIAN_PLANTED`].
    pub fn helper_fails(ctx: &mut Ctx) -> Result<Outcome, String> {
        if !super::runs_on_debian_planted(&ctx.machines, &ctx.chosen)? {
            return Ok(ctx.skip(DEBIAN_PLANTED));
        }
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("helper-fails", &[(DEBIAN_PLANTED, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-changed",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", DEBIAN_PLANTED])?;
        out.expect_exit(&[1])?;
        super::helper_fails(&out.json, DEBIAN_PLANTED, Distribution::Debian13)?;
        Ok(Outcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Role;
    use serde_json::json;

    const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn line(target: &str, check: &str, state: &str, reason: Option<&str>) -> Value {
        json!({"target": target, "check": check, "state": state, "reason": reason, "results": [], "fingerprint": FP})
    }

    fn response(lines: Vec<Value>) -> Value {
        json!({"ok": true, "corr": "r1", "state": "complete", "exit": 1, "lines": lines, "fingerprint": FP})
    }

    /// The distribution of a machine of the tests, by the start of its name.
    fn release_of(name: &str) -> Distribution {
        match name.split('-').next() {
            Some("ubuntu2204") => Distribution::Ubuntu2204,
            Some("ubuntu") => Distribution::Ubuntu2404,
            _ => Distribution::Debian13,
        }
    }

    /// The one check that a release leaves out, written here again so that a change of the library
    /// shows.
    fn has_check(name: &str, check: &str) -> bool {
        release_of(name) != Distribution::Ubuntu2204 || check != "audit-aide-scheduled"
    }

    fn full(planted: &[&str], clean: &[&str]) -> Vec<Value> {
        let mut out = Vec::new();
        for t in planted {
            for c in CHECKS.into_iter().filter(|c| has_check(t, c)) {
                out.push(line(t, c, planted_state(c).0, None));
            }
        }
        for t in clean {
            for c in CHECKS.into_iter().filter(|c| has_check(t, c)) {
                out.push(line(t, c, clean_state(c).0, None));
            }
        }
        out
    }

    fn full_check(out: &Value, planted: &[&str], clean: &[&str]) -> Result<(), String> {
        let [planted, clean] = [planted, clean].map(|names| {
            let machines = names.iter().map(|n| (*n, release_of(n)));
            machines.collect::<Vec<_>>()
        });
        super::full_check(out, &planted, &clean)
    }

    fn helper_fails(out: &Value, machine: &str) -> Result<(), String> {
        super::helper_fails(out, machine, release_of(machine))
    }

    /// A check that did not run on a release that has it, and a check that ran on the release that
    /// leaves it out.
    #[test]
    fn a_full_check_of_a_release_that_leaves_a_check_out() {
        let id = "audit-aide-scheduled";
        let p = ["ubuntu2204-planted", "debian-planted"];
        let c = ["ubuntu2204-clean", "debian-clean"];
        assert_eq!(full_check(&response(full(&p, &c)), &p, &c), Ok(()));
        for target in ["debian-planted", "debian-clean"] {
            let mut lines = full(&p, &c);
            lines.retain(|l| l["check"] != id || l["target"] != target);
            let error = full_check(&response(lines), &p, &c).unwrap_err();
            assert!(error.contains(&format!("missing [{id}]")), "{error}");
        }
        for target in ["ubuntu2204-planted", "ubuntu2204-clean"] {
            let mut lines = full(&p, &c);
            lines.push(line(target, id, "clean", None));
            let error = full_check(&response(lines), &p, &c).unwrap_err();
            assert!(error.contains(&format!("not wanted [{id}]")), "{error}");
        }
    }

    #[test]
    fn a_full_check() {
        let p = ["debian-planted", "ubuntu-planted"];
        let c = ["debian-clean", "ubuntu-clean"];
        assert!(full_check(&response(full(&p, &c)), &p, &c).is_ok());
        let mut lines = full(&p, &c);
        lines.pop();
        assert!(
            full_check(&response(lines), &p, &c)
                .unwrap_err()
                .contains("missing [time-synchronised]")
        );
        let mut lines = full(&p, &c);
        lines[0]["state"] = json!("clean");
        assert!(full_check(&response(lines), &p, &c).is_err());
        // A check that only a variant plants is not a finding on the base planted machine.
        for id in VARIANT_ONLY {
            let mut lines = full(&p, &c);
            let key = lines.iter().position(|l| l["check"] == id).unwrap();
            lines[key]["state"] = json!("finding");
            assert!(full_check(&response(lines), &p, &c).is_err(), "{id}");
        }
        let mut lines = full(&p, &c);
        lines[0]["reason"] = json!("x");
        assert!(full_check(&response(lines), &p, &c).is_err());
        // A check that the range cannot plant is clean on the planted machine too.
        let mut lines = full(&p, &c);
        let key = lines
            .iter()
            .position(|l| l["check"] == NOT_PLANTED[0])
            .unwrap();
        assert_eq!(lines[key]["state"], "clean");
        lines[key]["state"] = json!("finding");
        assert!(full_check(&response(lines), &p, &c).is_err());
        // No range machine passes these, so `clean` is wrong on the clean machine.
        for id in [
            "audit-backlog-limit",
            "audit-boot-enabled",
            "boot-fips-mode",
        ] {
            let mut lines = full(&p, &c);
            let key = lines.iter().rposition(|l| l["check"] == id).unwrap();
            assert_eq!(lines[key]["state"], "finding", "{id}");
            lines[key]["state"] = json!("clean");
            assert!(full_check(&response(lines), &p, &c).is_err(), "{id}");
        }
        let mut lines = full(&p, &c);
        lines.push(lines[0].clone());
        assert!(
            full_check(&response(lines), &p, &c)
                .unwrap_err()
                .contains("1301 lines, not 1300")
        );
        let mut lines = full(&p, &c);
        lines[1] = lines[0].clone();
        assert!(
            full_check(&response(lines), &p, &c)
                .unwrap_err()
                .contains("missing [accounts-duplicate-uid]")
        );
        let mut lines = full(&p, &c);
        lines[0]["fingerprint"] = json!("x");
        assert!(full_check(&response(lines), &p, &c).is_err());
        let mut lines = full(&p, &c);
        lines.last_mut().unwrap()["check"] = json!("other-check");
        assert!(full_check(&response(lines), &p, &c).is_err());
        let mut out = response(full(&p, &c));
        out["ok"] = json!(false);
        assert!(full_check(&out, &p, &c).is_err());
        let mut out = response(full(&p, &c));
        out.as_object_mut().unwrap().remove("fingerprint");
        assert!(full_check(&out, &p, &c).is_err());
    }

    #[test]
    fn a_wrong_line_shows_what_it_holds() {
        let p = ["debian-planted"];
        let c = ["debian-clean"];
        let error = |change: &dyn Fn(&mut Value)| {
            let mut lines = full(&p, &c);
            change(lines.last_mut().unwrap());
            full_check(&response(lines), &p, &c).unwrap_err()
        };
        let id = CHECKS[CHECKS.len() - 1];
        assert_eq!(
            error(&|line| {
                line["state"] = json!("finding");
                line["items"] =
                    json!([{"key": "udp", "fields": ["39504", "non-local", "-", "no"]}]);
            }),
            format!(
                "debian-clean {id} is Some(\"finding\"), not clean: \
                 items [{{\"fields\":[\"39504\",\"non-local\",\"-\",\"no\"],\"key\":\"udp\"}}], reason null, details []"
            )
        );
        // Each wrong line is in the error.
        let mut lines = full(&p, &c);
        lines[0]["state"] = json!("check_failed");
        lines[1]["state"] = json!("check_failed");
        lines[2]["reason"] = json!("odd");
        let error_of_three = full_check(&response(lines), &p, &c).unwrap_err();
        assert_eq!(error_of_three.lines().count(), 3, "{error_of_three}");
        let failed = error(&|line| {
            line["state"] = json!("check_failed");
            line["reason"] = json!("cannot_read");
            line["results"] = json!([{"detail": null}, {"detail": "nft list ruleset failed"}]);
        });
        assert!(
            failed.ends_with(
                "items null, reason \"cannot_read\", details [\"nft list ruleset failed\"]"
            ),
            "{failed}"
        );
        let reason = error(&|line| line["reason"] = json!("odd"));
        assert!(
            reason.ends_with("items null, reason \"odd\", details []"),
            "{reason}"
        );
        let long = error(&|line| {
            line["state"] = json!("finding");
            line["items"] = json!(["é".repeat(3000)]);
        });
        assert!(
            long.contains("...") && long.chars().count() < 1200,
            "{}",
            long.len()
        );
    }

    const PLANTED: [&str; 2] = ["debian-planted", "ubuntu-planted"];
    const CLEAN: [&str; 2] = ["debian-clean", "ubuntu-clean"];

    fn check_text(
        text: &str,
        planted: &[&str],
        clean: &[&str],
        out: &Value,
    ) -> Result<String, String> {
        let library = Library::built_in().unwrap();
        let [planted, clean] = [planted, clean].map(|names| {
            let machines = names.iter().map(|n| (*n, release_of(n)));
            machines.collect::<Vec<_>>()
        });
        super::check_text(text, &library, &planted, &clean, out)
    }

    /// The JSON response and the text of a good run, with the targets in the order of
    /// range/scope.toml.
    fn good_run() -> (Value, Vec<String>) {
        run_of(&[
            "debian-planted",
            "debian-clean",
            "ubuntu-planted",
            "ubuntu-clean",
        ])
    }

    /// The same for these targets.
    fn run_of(order: &[&str]) -> (Value, Vec<String>) {
        let state = |target: &str, check: &str| {
            if target.ends_with("-planted") {
                planted_state(check).0
            } else {
                clean_state(check).0
            }
        };
        let mut lines = Vec::new();
        let mut text = vec!["run: r2".to_string()];
        for target in order {
            let there = CHECKS.into_iter().filter(|c| has_check(target, c));
            let states: Vec<_> = there.map(|c| state(target, c)).collect();
            let clean = states.iter().filter(|s| **s == "clean").count();
            let finding = states.len() - clean;
            text.push(format!(
                "{target} strict clean={clean} finding={finding} check_failed=0 not_checked=0"
            ));
            if release_of(target) == Distribution::Ubuntu2204 {
                text.push(format!(
                    "{target} 1 check of the library has no rule for this release"
                ));
            }
        }
        for target in order {
            for check in CHECKS.into_iter().filter(|c| has_check(target, c)) {
                let state = state(target, check);
                lines.push(line(target, check, state, None));
                text.push(format!("{target} {check} {state}"));
            }
        }
        text.push(format!("fingerprint: {FP}"));
        let mut out = response(lines);
        out["targets"] = order.iter().map(|t| json!({"target": t})).collect();
        (out, text)
    }

    #[test]
    fn the_text_of_a_run() {
        let (out, text) = good_run();
        let check = |text: &[String]| check_text(&text.join("\n"), &PLANTED, &CLEAN, &out);
        assert_eq!(check(&text).unwrap(), "r2");
        let printed = format!("{}\n", text.join("\n"));
        assert_eq!(check_text(&printed, &PLANTED, &CLEAN, &out).unwrap(), "r2");

        // Lines 1 to 4 are the targets, the checks start at 5, and the last is the fingerprint.
        type Change = fn(&mut Vec<String>);
        let changes: [(&str, Change); 14] = [
            ("the text ends before `run: <corr>`", |t| t.clear()),
            ("the first line is \"debian-planted strict", |t| {
                t.remove(0);
            }),
            ("the first line is \"run: \"", |t| t[0] = "run: ".into()),
            ("the first line is \"run: a b\"", |t| {
                t[0] = "run: a b".into();
            }),
            ("not `debian-clean strict ...`", |t| {
                t.remove(2);
            }),
            ("not `debian-clean strict ...`", |t| t.swap(2, 3)),
            (
                "is \"debian-planted accounts-duplicate-uid finding\", not `debian-planted accounts-duplicate-name finding`",
                |t| {
                    t.remove(5);
                },
            ),
            ("not `debian-planted accounts-duplicate-uid finding`", |t| {
                t.insert(5, t[5].clone());
            }),
            (
                "is \"debian-planted accounts-duplicate-name clean\", not",
                |t| t[5] = "debian-planted accounts-duplicate-name clean".into(),
            ),
            (
                "is \"debian-planted - refused host_key_mismatch\", not",
                |t| {
                    t[1] = "debian-planted strict refused host_key_mismatch".into();
                    t.splice(
                        5..5 + CHECKS.len(),
                        ["debian-planted - refused host_key_mismatch".into()],
                    );
                },
            ),
            ("the text ends before the fingerprint", |t| {
                t.pop();
            }),
            ("not `fingerprint: <64 hex>`", |t| {
                *t.last_mut().unwrap() = "fingerprint: unknown".into();
            }),
            ("a line after the fingerprint: \"more\"", |t| {
                t.push("more".into());
            }),
            ("the text ends before `ubuntu-clean", |t| {
                t.truncate(t.len() - 4)
            }),
        ];
        for (want, change) in changes {
            let mut changed = text.clone();
            change(&mut changed);
            let error = check(&changed).unwrap_err();
            assert!(error.contains(want), "{error}, not {want}");
        }
    }

    /// Only a machine of a release that a check leaves out has the line with their number, directly after
    /// its own line.
    #[test]
    fn the_text_of_a_release_that_leaves_a_check_out() {
        let (planted, clean) = (
            ["debian-planted", "ubuntu2204-planted"],
            ["ubuntu2204-clean"],
        );
        let (out, text) = run_of(&["debian-planted", "ubuntu2204-planted", "ubuntu2204-clean"]);
        let check = |text: &[String]| check_text(&text.join("\n"), &planted, &clean, &out);
        assert_eq!(check(&text).unwrap(), "r2");
        let line = "ubuntu2204-planted 1 check of the library has no rule for this release";
        assert_eq!(text[3], line);
        type Change = fn(&mut Vec<String>);
        let changes: [Change; 5] = [
            |t| drop(t.remove(3)),
            |t| t[3] = t[3].replace("1 check of the library has", "2 checks of the library have"),
            |t| t[3] = t[3].replace("planted", "clean"),
            |t| t.swap(2, 3),
            |t| t.insert(4, t[3].clone()),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut changed = text.clone();
            change(&mut changed);
            assert!(check(&changed).is_err(), "{i}");
        }
        // A machine that has every check has no such line.
        let mut more = text.clone();
        more.insert(2, line.replace("ubuntu2204", "debian"));
        assert!(
            check(&more)
                .unwrap_err()
                .contains("not `ubuntu2204-planted strict ...`")
        );
    }

    #[test]
    fn the_targets_of_the_response_to_a_text_run() {
        let (out, text) = good_run();
        let text = text.join("\n");
        let check = |out: &Value| check_text(&text, &PLANTED, &CLEAN, out).unwrap_err();
        let mut lacks = out.clone();
        lacks["targets"].as_array_mut().unwrap().pop();
        assert!(check(&lacks).contains("the targets are"));
        let mut twice = out.clone();
        twice["targets"][1] = twice["targets"][0].clone();
        assert!(check(&twice).contains("the targets are"));
        let mut other = out.clone();
        other["targets"][3]["target"] = json!("debian-default");
        assert!(check(&other).contains("the targets are"));
        let mut more = out.clone();
        let extra = json!({"target": "debian-default"});
        more["targets"].as_array_mut().unwrap().push(extra);
        assert!(check(&more).contains("the targets are"));
        let mut none = out.clone();
        none.as_object_mut().unwrap().remove("targets");
        assert!(check(&none).contains("no targets array"));
    }

    #[test]
    fn the_status_of_a_text_run() {
        let status = |corr: &str, state: &str, exit: i32| json!({"ok": true, "corr": corr, "state": state, "exit": exit});
        assert!(check_run(&status("r2", "complete", 1), "r2", 1).is_ok());
        assert!(check_run(&status("r1", "complete", 1), "r2", 1).is_err());
        for state in ["running", "stopped", "interrupted"] {
            let error = check_run(&status("r2", state, 1), "r2", 1).unwrap_err();
            assert!(error.contains(state), "{error}");
        }
        assert!(check_run(&status("r2", "complete", 0), "r2", 1).is_err());
        assert!(check_run(&json!({}), "r2", 1).is_err());
    }

    #[test]
    fn helper_fails_is_skipped_only_without_debian() {
        let machine = |name: &str, distribution| Machine {
            name: name.to_string(),
            role: Role::Planted,
            distribution,
            address: None,
        };
        let (debian, ubuntu) = (Distribution::Debian13, Distribution::Ubuntu2404);
        let both = [
            machine(DEBIAN_PLANTED, debian),
            machine("ubuntu-planted", ubuntu),
        ];
        assert_eq!(runs_on_debian_planted(&both, &Distribution::ALL), Ok(true));
        assert_eq!(runs_on_debian_planted(&both, &[debian]), Ok(true));
        assert_eq!(runs_on_debian_planted(&both, &[ubuntu]), Ok(false));
        assert_eq!(runs_on_debian_planted(&[], &[ubuntu]), Ok(false));
        // Debian is chosen, and its machine is missing or has another distribution.
        for machines in [
            vec![machine("ubuntu-planted", ubuntu)],
            vec![machine(DEBIAN_PLANTED, ubuntu)],
        ] {
            let err = runs_on_debian_planted(&machines, &Distribution::ALL).unwrap_err();
            assert!(
                err.contains("machines file") && err.contains(DEBIAN_PLANTED),
                "{err}"
            );
        }
    }

    #[test]
    fn the_check_set_comes_from_the_clean_target() {
        let mut lines = full(&["p"], &["c"]);
        for l in &mut lines {
            if l["check"] == "package-below-fixed" {
                l["check"] = json!("new-check");
            }
        }
        let err = full_check(&response(lines), &["p"], &["c"]).unwrap_err();
        assert!(err.contains("the checks of c are not"), "{err}");
        let three: Vec<Value> = full(&["p"], &["c"])
            .into_iter()
            .filter(|l| l["check"] != "ssh-password-login")
            .collect();
        assert!(full_check(&response(three), &["p"], &["c"]).is_err());
    }

    #[test]
    fn a_clean_target() {
        let library = Library::built_in().unwrap();
        let baseline = |target: &str, state: &str| -> Vec<Value> {
            let checks = library.profile("baseline").unwrap();
            let required = checks.iter().flat_map(|c| c.requires());
            let ids: BTreeSet<&str> = checks
                .iter()
                .map(|c| c.id())
                .chain(required.map(String::as_str))
                .collect();
            let lines = ids.iter().map(|id| line(target, id, state, None));
            lines.collect()
        };
        let run = |lines: Vec<Value>| clean_target(&response(lines), "debian-clean");
        assert!(run(baseline("debian-clean", "clean")).is_ok());
        assert!(run(baseline("debian-clean", "finding")).is_err());
        assert!(run(baseline("ubuntu-clean", "clean")).is_err());
        // One check twice and another one not at all, so the number of lines is right.
        let mut twice = baseline("debian-clean", "clean");
        twice[1] = twice[0].clone();
        assert!(run(twice).unwrap_err().contains("a second line"));
        // A check of `baseline` that writes no line, and a check of `strict` only.
        let mut lacks = baseline("debian-clean", "clean");
        lacks.pop();
        assert!(run(lacks.clone()).is_err());
        lacks.push(line("debian-clean", "ssh-kex-fips", "clean", None));
        assert!(run(lacks).is_err());
        // A check of `strict` that a check of `baseline` requires.
        let at = |lines: &[Value]| {
            let mut lines = lines.iter();
            lines
                .position(|l| l["check"] == "mount-var-separate")
                .unwrap()
        };
        let mut lacks = baseline("debian-clean", "clean");
        lacks.remove(at(&lacks));
        assert!(run(lacks).is_err());
        let mut unclean = baseline("debian-clean", "clean");
        let required = at(&unclean);
        unclean[required]["state"] = json!("finding");
        assert!(run(unclean).is_err());
    }

    #[test]
    fn a_refused_target() {
        let refusal = |target: &str, check: Value, state: &str, reason: &str| {
            response(vec![
                json!({"target": target, "check": check, "state": state, "reason": reason, "results": [], "fingerprint": FP}),
            ])
        };
        let ok = refusal(
            "debian-planted",
            Value::Null,
            "refused",
            "host_key_mismatch",
        );
        assert!(refused(&ok, "debian-planted", "host_key_mismatch").is_ok());
        assert!(refused(&ok, "debian-clean", "host_key_mismatch").is_err());
        assert!(refused(&ok, "debian-planted", "helper_checksum_mismatch").is_err());
        let with_check = refusal(
            "debian-planted",
            json!("ssh-password-login"),
            "refused",
            "host_key_mismatch",
        );
        assert!(refused(&with_check, "debian-planted", "host_key_mismatch").is_err());
        let other_state = refusal(
            "debian-planted",
            Value::Null,
            "check_failed",
            "host_key_mismatch",
        );
        assert!(refused(&other_state, "debian-planted", "host_key_mismatch").is_err());
        let two = response(vec![ok["lines"][0].clone(), ok["lines"][0].clone()]);
        assert!(refused(&two, "debian-planted", "host_key_mismatch").is_err());
    }

    fn broken(results: Value) -> Value {
        let mut lines = Vec::new();
        for c in CHECKS {
            if c == "package-below-fixed" {
                lines.push(json!({"target": "debian-planted", "check": c, "state": "check_failed", "reason": "read_failed", "results": results, "fingerprint": FP}));
            } else {
                lines.push(line("debian-planted", c, planted_state(c).0, None));
            }
        }
        response(lines)
    }

    #[test]
    fn a_failing_helper_command() {
        let good = json!([{"argument": "libde265-0"}, {"argument": BROKEN_PACKAGE, "read_reason": "cannot_read"}]);
        assert!(helper_fails(&broken(good), "debian-planted").is_ok());
        let other_reason = json!([{"argument": BROKEN_PACKAGE, "read_reason": "timeout"}]);
        assert!(helper_fails(&broken(other_reason), "debian-planted").is_err());
        let none = json!([{"argument": "libde265-0"}]);
        assert!(helper_fails(&broken(none), "debian-planted").is_err());
        let two = json!([{"argument": BROKEN_PACKAGE, "read_reason": "cannot_read"}, {"argument": BROKEN_PACKAGE, "read_reason": "cannot_read"}]);
        assert!(helper_fails(&broken(two), "debian-planted").is_err());
        let all_finding = response(full(&["debian-planted"], &[]));
        assert!(helper_fails(&all_finding, "debian-planted").is_err());
    }

    /// The expectation of the committed plants for a distribution.
    fn committed(distribution: &str) -> Expected {
        let library = Library::built_in().unwrap();
        let text = include_str!("../../../range/plants.toml");
        let plants = Plants::parse(text, &library).unwrap();
        expected_of(&plants, &library, distribution).unwrap()
    }

    fn pair<'a>(planted: &'a str, clean: &'a str, expected: &'a Expected) -> [Detected<'a>; 2] {
        [(planted, true), (clean, false)].map(|(machine, planted)| Detected {
            machine,
            planted,
            expected,
        })
    }

    #[test]
    fn the_committed_plants_give_the_expectation() {
        for release in Distribution::ALL {
            let distribution = release.machines_value();
            let expected = committed(distribution);
            let checks = checks_on(release).unwrap();
            let not_on_range: BTreeSet<&str> =
                expected.not_on_range.iter().map(String::as_str).collect();
            let not_planted: BTreeSet<&str> = NOT_PLANTED
                .into_iter()
                .chain(VARIANT_ONLY)
                .chain(NEVER_CLEAN)
                .collect();
            assert_eq!(not_on_range, not_planted, "{distribution}");
            let ids: BTreeSet<&str> = expected
                .planted
                .union(&expected.not_on_range)
                .map(String::as_str)
                .collect();
            let wanted: BTreeSet<&str> = checks.iter().map(String::as_str).collect();
            assert_eq!(ids, wanted, "{distribution}");
            assert_eq!(expected.planted.len() + not_on_range.len(), checks.len());
        }
        let library = Library::built_in().unwrap();
        let plants = Plants::parse(include_str!("../../../range/plants.toml"), &library).unwrap();
        assert!(expected_of(&plants, &library, "debian 10").is_err());
    }

    #[test]
    fn detect_needs_one_right_line_for_each_check() {
        let (debian, ubuntu) = (committed("debian 13"), committed("ubuntu 24.04"));
        let mut machines = Vec::from(pair("debian-planted", "debian-clean", &debian));
        machines.extend(pair("ubuntu-planted", "ubuntu-clean", &ubuntu));
        let good = || {
            full(
                &["debian-planted", "ubuntu-planted"],
                &["debian-clean", "ubuntu-clean"],
            )
        };
        let error = |lines: Vec<Value>| detect(&response(lines), &machines).unwrap_err();
        assert_eq!(detect(&response(good()), &machines), Ok(()));

        let mut lines = good();
        lines[0]["state"] = json!("clean");
        assert!(error(lines).contains("debian-planted accounts-duplicate-name is"));
        let mut lines = good();
        lines.last_mut().unwrap()["state"] = json!("finding");
        assert!(error(lines).contains("not clean"));
        let mut lines = good();
        lines[1]["reason"] = json!("read_failed");
        assert!(error(lines).contains("read_failed"));
        let mut lines = good();
        lines.pop();
        assert_eq!(error(lines), "no line for ubuntu-clean time-synchronised");
        let mut lines = good();
        lines.push(lines[0].clone());
        assert!(error(lines).contains("a second line"));
        let mut lines = good();
        lines.push(line("debian-clean", "new-check", "clean", None));
        assert!(error(lines).contains("new-check, which has no plant"));
        let mut lines = good();
        lines.push(line("debian-default", CHECKS[0], "clean", None));
        assert!(error(lines).contains("an unexpected line"));
        // A target that the gate stopped.
        let mut lines = good();
        lines[0]["check"] = Value::Null;
        assert!(error(lines).contains("an unexpected line"));
        let mut lines = good();
        lines[0]["fingerprint"] = Value::Null;
        assert!(error(lines).contains("no fingerprint"));
    }

    /// Fault: `full-check` passes an answer that breaks a rule of `range/plants.toml`. Each answer here is wrong in one
    /// rule of [`detect`]. The call that the case makes must refuse it, and name that rule.
    #[test]
    fn full_check_refuses_what_the_plants_refuse() {
        let library = Library::built_in().unwrap();
        let text = include_str!("../../../range/plants.toml");
        let plants = Plants::parse(text, &library).unwrap();
        let (debian, ubuntu) = (Distribution::Debian13, Distribution::Ubuntu2404);
        let chosen = [debian, ubuntu];
        let planted = [("debian-planted", debian), ("ubuntu-planted", ubuntu)];
        let clean = [("debian-clean", debian), ("ubuntu-clean", ubuntu)];
        let judge = |out: &Value, plants: &Plants| {
            judge_full_check(out, plants, &library, &chosen, &planted, &clean)
        };
        let good = || full(&planted.map(|(m, _)| m), &clean.map(|(m, _)| m));
        assert_eq!(judge(&response(good()), &plants), Ok(()));

        let key = |lines: &[Value], target: &str, check: &str| {
            let mut all = lines.iter();
            all.position(|l| l["target"] == target && l["check"] == check)
                .unwrap()
        };
        let refused = |rule: &str, edit: &dyn Fn(&mut Vec<Value>)| {
            let mut lines = good();
            edit(&mut lines);
            let error = judge(&response(lines), &plants).unwrap_err();
            let (_, by_plants) = error
                .split_once("by range/plants.toml: ")
                .unwrap_or_else(|| panic!("{rule}: only the lists of the file refuse it: {error}"));
            assert!(by_plants.contains(rule), "{rule}: {error}");
        };
        // A planted check that is no finding. The three of the fix cases too, in each state and on each machine.
        for r in &crate::fixes::REVERSIBLE {
            for (machine, _) in planted {
                for state in ["clean", "check_failed", "not_checked"] {
                    refused(&format!("{machine} {} is", r.check), &|lines| {
                        let at = key(lines, machine, r.check);
                        lines[at]["state"] = json!(state);
                    });
                }
                refused(&format!("no line for {machine} {}", r.check), &|lines| {
                    lines.remove(key(lines, machine, r.check));
                });
            }
        }
        refused("ubuntu-clean ssh-password-login is", &|lines| {
            let at = key(lines, "ubuntu-clean", "ssh-password-login");
            lines[at]["state"] = json!("finding");
        });
        refused("read_failed", &|lines| {
            lines[1]["reason"] = json!("read_failed")
        });
        refused("no line for ubuntu-clean time-synchronised", &|lines| {
            lines.pop();
        });
        // Also for a check that the range does not plant.
        refused(
            &format!("no line for debian-clean {}", NOT_PLANTED[0]),
            &|lines| {
                lines.remove(key(lines, "debian-clean", NOT_PLANTED[0]));
            },
        );
        refused("a second line", &|lines| lines.push(lines[0].clone()));
        refused("new-check, which has no plant", &|lines| {
            lines.push(line("debian-clean", "new-check", "clean", None));
        });
        refused("an unexpected line", &|lines| {
            lines.push(line("debian-default", CHECKS[0], "clean", None));
        });
        refused("an unexpected line", &|lines| {
            lines[0]["check"] = Value::Null
        });
        refused("no fingerprint", &|lines| {
            lines[0]["fingerprint"] = Value::Null
        });
        for (key, value) in [("ok", json!(false)), ("fingerprint", Value::Null)] {
            let mut out = response(good());
            out[key] = value;
            let error = judge(&out, &plants).unwrap_err();
            assert!(error.contains("by range/plants.toml: "), "{key}: {error}");
        }

        // The message names a requirement that is not met.
        let expected = committed("debian 13");
        let mut pairs = expected.requires.iter();
        let (check, requirement) = pairs
            .find_map(|(check, all)| Some((check, all.first()?)))
            .unwrap();
        let hint = format!("its requirement {requirement} is not clean");
        refused(&hint, &|lines| {
            let at = key(lines, "debian-planted", requirement);
            lines[at]["state"] = json!("finding");
            let at = key(lines, "debian-planted", check);
            lines[at]["state"] = json!("not_checked");
            lines[at]["reason"] = json!("requirement_not_met");
        });

        // The lists of this file decide too. The plants say nothing about the state of a check that only a variant plants.
        let mut lines = good();
        let at = key(&lines, "debian-planted", VARIANT_ONLY[0]);
        lines[at]["state"] = json!("finding");
        let error = judge(&response(lines), &plants).unwrap_err();
        assert!(!error.contains("by range/plants.toml"), "{error}");

        // The file of the plants decides too, and not only the lists of this file.
        let mut fewer = String::new();
        for entry in text.split_inclusive("\n[[plant]]\n") {
            if !entry.starts_with("check = \"ssh-password-login\"\n") {
                fewer.push_str(entry);
            }
        }
        assert_ne!(fewer, text);
        let fewer = Plants::parse(&fewer, &library).unwrap();
        let error = judge(&response(good()), &fewer).unwrap_err();
        assert!(
            error.contains("ssh-password-login, which has no plant"),
            "{error}"
        );

        // Every chosen distribution has a machine of each role.
        let ubuntu_only = [clean[1]];
        for (planted, clean, want) in [
            (
                &planted[..],
                &ubuntu_only[..],
                "no clean machine of debian-13",
            ),
            (
                &planted[..1],
                &clean[..],
                "no planted machine of ubuntu-24.04",
            ),
        ] {
            let error = judge_full_check(
                &response(good()),
                &plants,
                &library,
                &chosen,
                planted,
                clean,
            );
            assert!(error.unwrap_err().contains(want), "{want}");
        }
    }

    #[test]
    fn detect_names_the_requirement_that_is_not_met() {
        let mut expected = committed("debian 13");
        expected.requires.insert(
            "ssh-password-login".into(),
            vec!["package-below-fixed".into()],
        );
        let mut lines = full(&["p"], &["c"]);
        let ssh = CHECKS
            .iter()
            .position(|c| *c == "ssh-password-login")
            .unwrap();
        lines[ssh]["state"] = json!("not_checked");
        lines[ssh]["reason"] = json!("requirement_not_met");
        let error = detect(&response(lines), &pair("p", "c", &expected)).unwrap_err();
        assert!(
            error.contains("p ssh-password-login is Some(\"not_checked\")")
                && error.contains("its requirement package-below-fixed is not clean"),
            "{error}"
        );
    }

    #[test]
    fn a_check_that_the_range_cannot_plant_passes_in_any_state() {
        let library = Library::built_in().unwrap();
        let text = r#"
[[plant]]
check = "ssh-password-login"
planted = [{ action = "systemctl", verb = "try-reload-or-restart", unit = "ssh.service" }]
values = [{ fact = "ssh_password_login", planted_value = "enabled", clean_value = "disabled" }]

[[plant]]
check = "management-port-public"
distributions = ["debian 13"]
not_on_range = "A reason."
values = [{ fact = "listening", argument = "8080", planted_value = "non-local firewall=allowed", clean_value = "not-listening" }]
"#;
        let plants = Plants::parse(text, &library).unwrap();
        let expected = expected_of(&plants, &library, "debian 13").unwrap();
        let ids = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>();
        assert_eq!(ids(&expected.planted), ["ssh-password-login"]);
        assert_eq!(ids(&expected.not_on_range), ["management-port-public"]);
        // The other distribution has no such entry.
        let ubuntu = expected_of(&plants, &library, "ubuntu 24.04").unwrap();
        assert!(ubuntu.not_on_range.is_empty());

        let machines = pair("p", "c", &expected);
        let good = |state: &str| {
            vec![
                line("p", "ssh-password-login", "finding", None),
                line("p", "management-port-public", state, None),
                line("c", "ssh-password-login", "clean", None),
                line("c", "management-port-public", state, None),
            ]
        };
        for state in ["clean", "finding"] {
            assert_eq!(detect(&response(good(state)), &machines), Ok(()));
        }
        let mut lines = good("clean");
        lines.pop();
        assert_eq!(
            detect(&response(lines), &machines).unwrap_err(),
            "no line for c management-port-public"
        );
        let mut lines = good("clean");
        lines.push(lines[3].clone());
        assert!(
            detect(&response(lines), &machines)
                .unwrap_err()
                .contains("a second line")
        );
        // A check with no entry for the distribution.
        assert!(detect(&response(good("clean")), &pair("p", "c", &ubuntu)).is_err());
    }
}
