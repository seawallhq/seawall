//! Tests of the plants of the test range: range/plants.toml loads against the built-in library,
//! every check has a plant for each release it lists, on the release of the range that stands in for
//! it, and for each release of the range that its pattern covers, and every check is a finding on its
//! planted values and clean on its clean values. A new check needs a plant, and no new test code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use checks::plants::{Action, Plant, Plants, Role, Verb};
use checks::tables::range_release;
use checks::{Check, Context, Fact, Library, ReadKey, ReadOutcome, RequirementState, State};
use protocol::parse::config::{self, Texts};
use protocol::parse::pam::{self, Lookup};
use protocol::tables::config_file;

/// The day of each evaluation. On a later day, a clean value of a release can be a finding.
const TODAY: &str = "2026-12-22";

/// The releases that every check lists.
const RELEASES: [&str; 4] = ["debian 13", "ubuntu 24.04", "debian 12", "ubuntu 22.04"];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn built_in() -> Library {
    Library::built_in().unwrap_or_else(|e| panic!("{e}"))
}

fn range_plants(library: &Library) -> Plants {
    let text = fs::read_to_string(repo().join("range/plants.toml")).unwrap();
    Plants::parse(&text, library).unwrap_or_else(|e| panic!("range/plants.toml: {e}"))
}

/// Every check of the library: the format puts every check in strict.
fn every_check(library: &Library) -> Vec<&Check> {
    library.profile("strict").unwrap()
}

/// The state of a check on a target of this distribution with these read values, every
/// required check given as clean. A read without a value fails.
fn state(check: &Check, distribution: &str, values: &[(ReadKey, Option<String>)]) -> State {
    let reads: BTreeMap<ReadKey, ReadOutcome> = values
        .iter()
        .filter_map(|(k, v)| {
            v.as_ref()
                .map(|v| (k.clone(), ReadOutcome::Complete(v.clone())))
        })
        .collect();
    let requirements: BTreeMap<String, RequirementState> = check
        .requires()
        .iter()
        .map(|id| (id.clone(), RequirementState::Clean))
        .collect();
    let evaluation = check.evaluate(&Context {
        distribution: Some(distribution),
        reads: &reads,
        requirements: &requirements,
        today: TODAY,
        advisories: None,
    });
    if evaluation.state == State::CheckFailed {
        assert_eq!(
            evaluation.reason.as_deref(),
            Some("read_failed"),
            "{}",
            check.id()
        );
    }
    evaluation.state
}

fn planted_values(plant: &Plant) -> Vec<(ReadKey, Option<String>)> {
    plant
        .values()
        .iter()
        .map(|v| (v.key.clone(), v.planted.clone()))
        .collect()
}

fn clean_values(plant: &Plant) -> Vec<(ReadKey, Option<String>)> {
    plant
        .values()
        .iter()
        .map(|v| (v.key.clone(), v.clean.clone()))
        .collect()
}

/// The checks that wait for a machine of the range, each with the release of that machine.
const WAITS_FOR_A_MACHINE: [(&str, &str); 2] = [
    ("boot-os-supported", "almalinux 10"),
    ("boot-os-supported", "rocky 9"),
];

/// Whether checks-library/expected/ has a state for the check on this release.
fn has_expected_state(check: &str, release: &str) -> bool {
    let name = format!("{}.toml", release.replace(' ', "-"));
    let path = repo().join("checks-library/expected").join(name);
    if !path.exists() {
        return false;
    }
    let file: toml::Table = toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    file["expected"].get(check).is_some()
}

#[test]
fn every_check_has_a_plant_for_each_distribution() {
    let library = built_in();
    let plants = range_plants(&library);
    // The releases of the range are those that the checks name.
    let releases: BTreeSet<&String> = every_check(&library)
        .into_iter()
        .filter(|c| c.names_exact_releases())
        .flat_map(|c| c.distributions())
        .collect();
    assert_eq!(releases.len(), RELEASES.len());
    let mut waits = BTreeSet::new();
    for check in every_check(&library) {
        let covered = releases.iter().map(|r| r.as_str());
        let listed = check.distributions().iter().map(String::as_str);
        // A release beside a pattern, each on the machine that stands in for it.
        let wanted: BTreeSet<&str> = covered
            .filter(|r| check.runs_on(r))
            .chain(listed.filter(|d| !d.ends_with(" *")).map(range_release))
            .collect();
        for distribution in wanted {
            let base = plants
                .plants()
                .iter()
                .filter(|p| {
                    p.check() == check.id()
                        && p.variant().is_none()
                        && p.distributions().iter().any(|d| d == distribution)
                })
                .count();
            let expected = has_expected_state(check.id(), distribution);
            if WAITS_FOR_A_MACHINE.contains(&(check.id(), distribution)) {
                assert!(
                    base == 0 && !expected,
                    "{}: {distribution} has a plant or an expected state, so it no longer waits",
                    check.id()
                );
                waits.insert((check.id(), distribution));
                continue;
            }
            assert!(
                expected,
                "{}: needs a state in checks-library/expected/ for {distribution}",
                check.id()
            );
            assert_eq!(
                base,
                1,
                "{}: needs one plant (or not_on_range) in range/plants.toml for {distribution}",
                check.id()
            );
        }
    }
    assert_eq!(waits, BTreeSet::from(WAITS_FOR_A_MACHINE));
}

#[test]
fn planted_values_are_findings_and_clean_values_clean() {
    let library = built_in();
    let plants = range_plants(&library);
    for plant in plants.plants() {
        let check = library.check(plant.check()).unwrap();
        for distribution in plant.distributions() {
            let at = format!("{} {:?} on {distribution}", check.id(), plant.variant());
            let planted = planted_values(plant);
            match plant.variant() {
                None => {
                    assert_eq!(state(check, distribution, &planted), State::Finding, "{at}");
                    let clean = clean_values(plant);
                    assert_eq!(state(check, distribution, &clean), State::Clean, "{at}");
                }
                Some(_) => {
                    let expected = if planted.iter().any(|(_, v)| v.is_none()) {
                        State::CheckFailed
                    } else {
                        State::Finding
                    };
                    assert_eq!(state(check, distribution, &planted), expected, "{at}");
                }
            }
        }
    }
}

#[test]
fn dpkg_unreadable_makes_the_package_check_fail() {
    let library = built_in();
    let plants = range_plants(&library);
    let variants: Vec<&Plant> = plants
        .plants()
        .iter()
        .filter(|p| p.variant() == Some("dpkg-unreadable"))
        .collect();
    let distributions: BTreeSet<&str> = variants
        .iter()
        .flat_map(|p| p.distributions())
        .map(String::as_str)
        .collect();
    assert_eq!(distributions, BTreeSet::from(RELEASES));
    for plant in variants {
        assert_eq!(plant.check(), "package-below-fixed");
        let check = library.check(plant.check()).unwrap();
        for distribution in plant.distributions() {
            assert_eq!(
                state(check, distribution, &planted_values(plant)),
                State::CheckFailed
            );
        }
        assert!(matches!(
            plant.planted().last(),
            Some(Action::AppendLine { path, line }) if path == "/var/lib/dpkg/status" && !line.contains(':')
        ));
    }
}

#[test]
fn package_plants_install_the_versions_of_the_images() {
    let library = built_in();
    let plants = range_plants(&library);
    let text = fs::read_to_string(repo().join("range/machines.toml")).unwrap();
    let machines: toml::Table = toml::from_str(&text).unwrap();
    let images = machines["image"].as_table().unwrap();
    let installs = |actions: &[Action]| -> Vec<(String, String)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::InstallPackage { name, version } => Some((name.clone(), version.clone())),
                _ => None,
            })
            .collect()
    };
    let mut seen = 0;
    for machine in machines["machine"].as_array().unwrap() {
        let distribution = machine["distribution"].as_str().unwrap();
        let image = &images[machine["image"].as_str().unwrap()];
        let package = image["planted_package"].as_str().unwrap().to_string();
        let version = |key: &str| image[key].as_str().unwrap().to_string();
        for plant in plants.plants() {
            if !plant.distributions().iter().any(|d| d == distribution) {
                continue;
            }
            if plant.check() != "package-below-fixed" {
                continue;
            }
            let planted = installs(plant.planted());
            let clean = installs(plant.clean());
            seen += 1;
            assert_eq!(
                planted,
                [(package.clone(), version("planted_version"))],
                "{} on {distribution}",
                plant.check()
            );
            if plant.variant().is_none() {
                assert_eq!(
                    clean,
                    [(package.clone(), version("fixed_version"))],
                    "{} on {distribution}",
                    plant.check()
                );
            }
        }
    }
    assert!(seen > 0);
}

/// Two planted versions of one package on one distribution would make the second install fail,
/// because the first one is held.
#[test]
fn every_plant_installs_the_same_version_of_a_package() {
    let library = built_in();
    let plants = range_plants(&library);
    let mut versions: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for plant in plants.plants() {
        for distribution in plant.distributions() {
            for action in plant.planted() {
                let Action::InstallPackage { name, version } = action else {
                    continue;
                };
                let first = *versions
                    .entry((distribution, name))
                    .or_insert(version.as_str());
                assert_eq!(first, version, "{} {name} {distribution}", plant.check());
            }
        }
    }
    assert!(versions.len() > 2);
}

/// The design's cap on untested checks: the range plants at least 95% of the checks, some of them
/// only with a variant.
#[test]
fn at_most_one_check_in_twenty_is_not_on_the_range() {
    let library = built_in();
    let plants = range_plants(&library);
    let not_on_range: BTreeSet<&str> = plants
        .plants()
        .iter()
        .filter(|p| p.not_on_range().is_some())
        .map(Plant::check)
        .filter(|id| {
            let mut plants = plants.plants().iter();
            !plants.any(|p| p.check() == *id && p.variant().is_some())
        })
        .collect();
    assert_eq!(
        not_on_range,
        BTreeSet::from([
            "accounts-root-gid0",
            "accounts-root-locked-or-set",
            "audit-backlog-limit",
            "audit-boot-enabled",
            "boot-apparmor-at-boot",
            "boot-apparmor-installed",
            "boot-fips-mode",
            "logging-journald-active",
            "mount-dev-shm-separate",
            "pam-unix-present",
            "service-ssh-active",
            "ssh-pubkey-auth",
            "sudo-installed"
        ])
    );
    let checks = every_check(&library).len();
    assert!(
        not_on_range.len() * 20 <= checks,
        "{} of {checks} checks are not_on_range",
        not_on_range.len()
    );
}

/// dpkg asks a question about a configuration file that is there before its package, and a mode
/// can be set only on a file that exists. So a plant changes a file of a package only after the
/// action that installs the package. The Ubuntu images have cron, and the Debian images have only
/// some of its folders.
#[test]
fn a_package_comes_before_the_plants_of_its_files() {
    let library = built_in();
    let plants = range_plants(&library);
    let at: &[&str] = &["/etc/at.deny"];
    let auditd: &[&str] = &[
        "/etc/audit/auditd.conf",
        "/sbin/auditctl",
        "/var/log/audit",
        "/var/log/audit/audit.log",
    ];
    // Ubuntu 22.04 gets only aide, and its plant writes the files that aide-common has elsewhere.
    let aide: &[&str] = &["/etc/aide/aide.conf.d/90_seawall_range"];
    let cron: &[&str] = &["/etc/crontab", "/etc/cron.hourly", "/etc/cron.monthly"];
    let mut changes = 0;
    for distribution in RELEASES {
        for role in [Role::Planted, Role::Clean] {
            let actions = plants.actions(role, distribution, None).unwrap();
            let installs = |package: &str| {
                actions.iter().position(
                    |a| matches!(a, Action::InstallPackage { name, .. } if name == package),
                )
            };
            for (i, action) in actions.iter().enumerate() {
                let (path, chmod) = match action {
                    Action::WriteFile { path, .. } | Action::AppendLine { path, .. } => {
                        (path, false)
                    }
                    Action::Chmod { path, .. } => (path, true),
                    _ => continue,
                };
                let place = format!("{role:?} {distribution} {path}");
                for (package, files) in [
                    ("at", at),
                    ("cron", cron),
                    ("auditd", auditd),
                    ("aide", aide),
                    ("aide-common", aide),
                ] {
                    if !files.contains(&path.as_str()) {
                        continue;
                    }
                    changes += 1;
                    let in_image = package == "cron" && distribution.starts_with("ubuntu");
                    match installs(package) {
                        Some(install) => assert!(install < i, "{place}"),
                        None => assert!(!chmod || in_image, "{place}: nothing brings the file"),
                    }
                }
            }
        }
    }
    // /etc/at.deny on each of the eight machines, and the three files of cron on six of them. The
    // files of auditd: ten changes on a planted machine and one on a clean one. The file of aide
    // counts for both of its packages.
    assert_eq!(changes, 8 + 6 * 3 + 4 * (10 + 1) + 8 * 2);
}

#[test]
fn machine_selection() {
    let library = built_in();
    let plants = range_plants(&library);
    let checks_of = |role, distribution, variant| -> Vec<String> {
        plants
            .selected(role, distribution, variant)
            .unwrap()
            .into_iter()
            .map(|(p, _)| p.check().to_string())
            .collect()
    };
    // A default machine runs no action, also on a distribution that no plant lists.
    for distribution in ["debian 13", "debian 12", "debian 11", "ubuntu 26.04"] {
        assert!(
            plants
                .actions(Role::Default, distribution, None)
                .unwrap()
                .is_empty(),
            "{distribution}"
        );
    }
    let base = [
        "mount-var-nodev",
        "mount-var-nosuid",
        "mount-var-log-nodev",
        "mount-var-log-nosuid",
        "mount-var-log-noexec",
        "mount-var-log-audit-nodev",
        "mount-var-log-audit-nosuid",
        "mount-var-log-audit-noexec",
        "mount-var-tmp-nodev",
        "mount-var-tmp-nosuid",
        "mount-var-tmp-noexec",
        "mount-home-nodev",
        "mount-home-nosuid",
        "mount-tmp-nodev",
        "mount-tmp-nosuid",
        "mount-tmp-noexec",
        "mount-dev-shm-nodev",
        "mount-dev-shm-nosuid",
        "mount-dev-shm-noexec",
        "ssh-password-login",
        "ssh-access-limited",
        "ssh-ciphers-fips",
        "ssh-ciphers-no-weak",
        "ssh-empty-passwords-off",
        "ssh-gssapi-off",
        "ssh-hostbased-off",
        "ssh-ignore-rhosts",
        "ssh-kex-fips",
        "ssh-kex-no-weak",
        "ssh-login-grace-time",
        "ssh-macs-fips",
        "ssh-macs-no-weak",
        "ssh-match-overrides",
        "ssh-max-auth-tries",
        "ssh-max-startups",
        "ssh-root-login-off",
        "ssh-tcp-forwarding-off",
        "ssh-use-pam",
        "ssh-x11-forwarding-off",
        "ssh-user-environment-off",
        "ssh-log-level",
        "ssh-banner",
        "ssh-client-alive-count",
        "ssh-client-alive-interval",
        "ssh-max-sessions",
        "ssh-x11-localhost",
        "ssh-config-perms",
        "ssh-dropin-perms",
        "ssh-host-private-keys",
        "ssh-host-public-keys",
        "ssh-client-ciphers-fips",
        "ssh-client-macs-fips",
        "default-account-unlocked",
        "management-port-public",
        "package-below-fixed",
        "pam-pwquality-minlen",
        "pam-pwquality-classes",
        "pam-pwquality-dictcheck",
        "pam-pwquality-difok",
        "pam-pwquality-enforcing",
        "pam-pwquality-maxrepeat",
        "pam-pwquality-maxsequence",
        "pam-pwquality-root",
        "pam-lastlog",
        "pam-faildelay",
        "pam-faillock-audit",
        "pam-faillock-deny",
        "pam-faillock-interval",
        "pam-faillock-root",
        "pam-faillock-unlock-time",
        "pam-nullok-off",
        "pam-pwhistory-present",
        "pam-unix-strong-hash",
        "firewall-default-drop",
        "firewall-loopback-only-local",
        "firewall-open-ports-ruled",
        "firewall-unexpected-listener",
        "firewall-seawall-tables-loaded",
        "boot-coredump-storage-off",
        "boot-console-lock-tool",
        "boot-apparmor-enforce",
        "boot-apparmor-no-unconfined",
        "package-ftp-client-absent",
        "package-nis-client-absent",
        "package-rsh-client-absent",
        "package-telnet-client-absent",
        "service-avahi-off",
        "service-bluetooth-off",
        "service-cups-off",
        "service-dhcp-server-off",
        "service-dns-server-off",
        "service-dnsmasq-off",
        "service-ftp-server-off",
        "service-inetd-off",
        "service-ldap-server-off",
        "service-mail-imap-off",
        "service-mta-local-only",
        "service-nfs-server-off",
        "service-nis-server-off",
        "service-rpcbind-off",
        "service-rsync-server-off",
        "service-samba-off",
        "service-snmp-off",
        "service-telnet-server-off",
        "service-tftp-server-off",
        "service-web-proxy-off",
        "service-web-server-off",
        "service-x-display-manager-off",
        "package-prelink-absent",
        "service-failed-units",
        "service-restart-loop",
        "package-ldap-client-absent",
        "package-talk-absent",
        "service-apport-off",
        "service-autofs-off",
        "service-ctrl-alt-del-off",
        "service-kdump-off",
        "logging-rsyslog-active",
        "logging-journal-remote-off",
        "logging-rsyslog-no-listen",
        "logging-forward-to-syslog",
        "logging-journald-persistent",
        "logging-remote-host",
        "logging-rsyslog-file-mode",
        "logging-journald-compress",
        "logging-logrotate-present",
        "time-daemon-active",
        "time-chrony-user",
        "time-servers-set",
        "time-synchronised",
        "time-rtc-utc",
        "audit-rules-access",
        "audit-rules-cron",
        "audit-rules-delete",
        "audit-rules-identity",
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
        "audit-rules-immutable",
        "audit-space-left-action",
        "audit-admin-space-left-action",
        "audit-disk-full-action",
        "audit-disk-error-action",
        "audit-max-log-file",
        "audit-max-log-file-action",
        "audit-conf-perms",
        "audit-log-dir-perms",
        "audit-log-files-perms",
        "audit-tools-perms",
        "audit-aide-scheduled",
        "audit-aide-audit-tools",
        "cron-active",
        "at-allow-exists",
        "at-files-perms",
        "cron-allow-perms",
        "cron-crontab-perms",
        "cron-d-perms",
        "cron-daily-perms",
        "cron-hourly-perms",
        "cron-monthly-perms",
        "cron-weekly-perms",
        "accounts-empty-password",
        "accounts-password-shadowed",
        "accounts-root-locked",
        "accounts-duplicate-name",
        "accounts-duplicate-uid",
        "accounts-encrypt-method",
        "accounts-home-owner-mode",
        "accounts-invalid-shell-locked",
        "accounts-root-path",
        "accounts-shadow-group-empty",
        "accounts-system-no-shell",
        "accounts-uid0-only-root",
        "groups-gid0-only-root",
        "accounts-existing-max-age",
        "accounts-existing-min-age",
        "accounts-existing-inactive",
        "accounts-gid-exists",
        "accounts-home-exists",
        "accounts-inactive",
        "accounts-last-change-past",
        "accounts-nologin-not-in-shells",
        "accounts-pass-max-days",
        "accounts-pass-min-days",
        "accounts-pass-warn-age",
        "accounts-root-umask",
        "accounts-shell-timeout",
        "accounts-umask-login-defs",
        "groups-duplicate-gid",
        "groups-duplicate-name",
        "files-hosts-equiv",
        "files-bin-dirs",
        "files-group",
        "files-group-backup",
        "files-gshadow",
        "files-gshadow-backup",
        "files-lib-dirs",
        "files-opasswd",
        "files-passwd",
        "files-passwd-backup",
        "files-shadow",
        "files-shadow-backup",
        "files-tls-private-keys",
        "files-auth-log",
        "files-cloud-init-log",
        "files-journal-dirs",
        "files-journal-files",
        "files-journalctl",
        "files-syslog",
        "files-var-log-dir",
        "files-wtmp-btmp",
        "files-issue",
        "files-issue-net",
        "files-motd",
        "files-shells",
        "su-restricted",
        "sudo-all-rules-listed",
        "sudo-no-authenticate",
        "sudo-nopasswd-rules",
        "sudo-timestamp-timeout",
        "sudo-use-pty",
        "sudoers-dropin-perms",
        "sudoers-perms",
        "sudo-logfile",
        "sysctl-ipv4-forwarding-off",
        "sysctl-ipv6-forwarding-off",
        "sysctl-tcp-syncookies",
        "sysctl-aslr-full",
        "sysctl-bpf-jit-harden",
        "sysctl-dmesg-restrict",
        "sysctl-kexec-off",
        "sysctl-kptr-restrict",
        "sysctl-protected-fifos",
        "sysctl-protected-hardlinks",
        "sysctl-protected-regular",
        "sysctl-protected-symlinks",
        "sysctl-ptrace-scope",
        "sysctl-suid-dumpable-off",
        "sysctl-unprivileged-bpf-off",
        "sysctl-ipv4-all-log-martians",
        "sysctl-ipv4-default-log-martians",
        "sysctl-icmp-bogus-ignored",
        "sysctl-icmp-broadcasts-ignored",
        "sysctl-ipv4-all-accept-redirects-off",
        "sysctl-ipv4-all-rp-filter",
        "sysctl-ipv4-all-secure-redirects-off",
        "sysctl-ipv4-all-send-redirects-off",
        "sysctl-ipv4-all-source-route-off",
        "sysctl-ipv4-default-accept-redirects-off",
        "sysctl-ipv4-default-rp-filter",
        "sysctl-ipv4-default-secure-redirects-off",
        "sysctl-ipv4-default-send-redirects-off",
        "sysctl-ipv4-default-source-route-off",
        "sysctl-ipv6-all-accept-ra-off",
        "sysctl-ipv6-all-accept-redirects-off",
        "sysctl-ipv6-all-source-route-off",
        "sysctl-ipv6-default-accept-ra-off",
        "sysctl-ipv6-default-accept-redirects-off",
        "sysctl-ipv6-default-source-route-off",
        "sysctl-sysrq-off",
        "kmod-bluetooth-off",
        "kmod-dccp-off",
        "kmod-rds-off",
        "kmod-sctp-off",
        "kmod-tipc-off",
        "kmod-firewire-core-off",
        "kmod-usb-storage-off",
        "kmod-cramfs-off",
        "kmod-freevxfs-off",
        "kmod-hfs-off",
        "kmod-hfsplus-off",
        "kmod-jffs2-off",
        "kmod-overlay-off",
        "kmod-squashfs-off",
        "kmod-udf-off",
        "boot-apt-authenticated",
        "boot-auto-security-updates",
        "boot-grub-password",
        "boot-core-dumps-limited",
        "boot-grub-cfg-perms",
        "boot-apt-remove-unused",
        "boot-banner-issue",
        "boot-banner-issue-net",
        "boot-banner-motd",
        "boot-max-logins",
    ];
    // On Debian 12, rsyslog comes before inetutils-inetd, or that package takes /dev/log away.
    let order = |distribution: &str| -> Vec<&str> {
        let mut ids = base.to_vec();
        if distribution == "debian 12" {
            ids.retain(|id| *id != "logging-rsyslog-active");
            let inetd = ids.iter().position(|id| *id == "service-inetd-off");
            ids.insert(inetd.unwrap(), "logging-rsyslog-active");
        }
        // The package of Ubuntu 22.04 has no timer.
        if distribution == "ubuntu 22.04" {
            ids.retain(|id| *id != "audit-aide-scheduled");
        }
        ids
    };
    for distribution in RELEASES {
        for role in [Role::Planted, Role::Clean] {
            assert_eq!(
                checks_of(role, distribution, None),
                order(distribution),
                "{distribution}"
            );
        }
    }
    // The checks that only a variant plants have no base plant on a machine, but those of
    // one-file-system, which also replaces the base plants of the options.
    // The variant comes before the first plant that writes an entry of an account file.
    let first_account = |ids: &[&str]| {
        let mut ids = ids.iter();
        ids.position(|id| *id == "accounts-password-shadowed")
            .unwrap()
    };
    let folders = ["var", "var-log", "var-log-audit", "var-tmp", "home", "tmp"];
    let one_file_system: Vec<String> = folders
        .iter()
        .flat_map(|folder| {
            let options = ["nodev", "nosuid", "noexec", "separate"].into_iter();
            // No check of the catalogue asks for noexec on these two.
            let all = !["var", "home"].contains(folder);
            options
                .filter(move |o| all || *o != "noexec")
                .map(move |o| format!("mount-{folder}-{o}"))
        })
        .collect();
    let one_file_system: Vec<&str> = one_file_system.iter().map(String::as_str).collect();
    for (variant, planted) in [
        ("ufw-allow-ssh", &["firewall-ufw-rate-limit"][..]),
        ("two-managers", &["firewall-one-manager"]),
        ("no-cron-allow", &["cron-allow-exists"]),
        (
            "two-time-daemons",
            &["time-one-daemon", "time-chrony-maxpoll"],
        ),
        ("os-release-old", &["boot-os-supported"]),
        (
            "pam-modules-off",
            &["pam-faillock-present", "pam-pwquality-present"],
        ),
        ("one-file-system", &one_file_system),
    ] {
        for distribution in RELEASES {
            // The image of Debian 13 has a tmpfs at /tmp.
            let mut planted = planted.to_vec();
            planted.retain(|id| distribution != "debian 13" || !id.starts_with("mount-tmp-"));
            let checks = checks_of(Role::Planted, distribution, Some(variant));
            let mut base = order(distribution);
            base.retain(|id| !planted.contains(id));
            let at = first_account(&base);
            let end = at + planted.len();
            assert_eq!(checks[..at], base[..at], "{variant} {distribution}");
            assert_eq!(checks[at..end], planted, "{variant} {distribution}");
            assert_eq!(checks[end..], base[at..], "{variant} {distribution}");
        }
    }
    // The variant no-audit plants its three checks, and nothing installs aide there: the other two
    // checks of aide have a plant with no action.
    for distribution in RELEASES {
        let selected = plants
            .selected(Role::Planted, distribution, Some("no-audit"))
            .unwrap();
        let of_variant = selected.iter().filter(|(p, _)| p.variant().is_some());
        let mut ids: Vec<&str> = of_variant.map(|(p, _)| p.check()).collect();
        ids.retain(|id| *id != "audit-aide-scheduled");
        assert_eq!(
            ids,
            [
                "audit-installed",
                "audit-active",
                "audit-aide-installed",
                "audit-aide-audit-tools"
            ],
            "{distribution}"
        );
        let mut actions = selected.iter().flat_map(|(_, actions)| *actions);
        assert!(
            !actions.any(
                |a| matches!(a, Action::InstallPackage { name, .. } if name.starts_with("aide"))
            ),
            "{distribution}"
        );
    }
    // The variant's plant replaces the base plant of its check.
    let at = first_account(&order("debian 13"));
    let selected = plants
        .selected(Role::Planted, "debian 13", Some("dpkg-unreadable"))
        .unwrap();
    let variant = selected
        .iter()
        .position(|(p, _)| p.variant() == Some("dpkg-unreadable"));
    assert_eq!(variant, Some(at - 1));
    assert_eq!(selected[at].0.check(), "accounts-password-shadowed");
    assert_eq!(
        selected
            .iter()
            .filter(|(p, _)| p.check() == "package-below-fixed")
            .count(),
        1
    );
    // The clean machine of a distribution runs no planted action.
    let clean = plants.actions(Role::Clean, "debian 13", None).unwrap();
    assert!(clean.iter().all(|a| !matches!(a, Action::Useradd { .. })));
    // Refusals.
    for (role, distribution, variant) in [
        (Role::Clean, "debian 13", Some("dpkg-unreadable")),
        (Role::Default, "debian 13", Some("dpkg-unreadable")),
        (Role::Planted, "debian 13", Some("no-such-variant")),
        (Role::Planted, "debian 11", None),
        (Role::Clean, "debian 11", None),
        (Role::Default, "debian 11", Some("dpkg-unreadable")),
    ] {
        assert!(
            plants.actions(role, distribution, variant).is_err(),
            "{role:?} {distribution} {variant:?}"
        );
    }
}

/// An odd entry of an account file can stop the scripts of a package or a service. So on each
/// machine, with each variant too, no action after the first such entry installs a package or
/// starts a service. The line that breaks the dpkg status file comes after every install too.
#[test]
fn no_package_or_service_action_follows_an_odd_account_entry() {
    let library = built_in();
    let plants = range_plants(&library);
    let variants: BTreeSet<&str> = plants.plants().iter().filter_map(Plant::variant).collect();
    assert_eq!(variants.len(), 9);
    let machines = [(Role::Clean, None), (Role::Planted, None)]
        .into_iter()
        .chain(variants.iter().map(|v| (Role::Planted, Some(*v))));
    for (role, variant) in machines {
        for distribution in RELEASES {
            let at = format!("{role:?} {distribution} {variant:?}");
            let actions = plants.actions(role, distribution, variant).unwrap();
            let last = actions.iter().rposition(|a| {
                matches!(a, Action::InstallPackage { .. } | Action::Systemctl { .. })
            });
            let first_of = |files: &[&str]| {
                actions.iter().position(|a| match a {
                    Action::WriteFile { path, .. }
                    | Action::AppendLine { path, .. }
                    | Action::SetField { path, .. } => files.contains(&path.as_str()),
                    _ => false,
                })
            };
            let entry = first_of(&["/etc/passwd", "/etc/shadow", "/etc/group"]);
            assert_eq!(entry.is_some(), role == Role::Planted, "{at}");
            assert!(entry.is_none_or(|entry| last.unwrap() < entry), "{at}");
            // A line with no colon is no field of an entry. The empty line closes the stand-in entry
            // of the rsh client and breaks nothing.
            let status = actions.iter().position(|a| {
                matches!(a, Action::AppendLine { path, line }
                    if path == "/var/lib/dpkg/status" && !line.is_empty() && !line.contains(':'))
            });
            assert_eq!(status.is_some(), variant == Some("dpkg-unreadable"), "{at}");
            assert!(status.is_none_or(|status| last.unwrap() < status), "{at}");
        }
    }
    // Without a plant that writes an account file, the variant comes last.
    let text = format!(
        "{}{}",
        ssh_plant(&format!("variant = \"v\"\n{SSH_GOOD}"))
            .replace(", clean_value = \"disabled\"", ""),
        ssh_plant(SSH_GOOD)
    ) + "[[plant]]\ncheck = \"accounts-pass-warn-age\"\nplanted = [{ action = \"append_line\", path = \"/etc/login.defs\", line = \"PASS_WARN_AGE 0\" }]\nvalues = [{ fact = \"config_value\", argument = \"login_defs PASS_WARN_AGE\", planted_value = \"0\", clean_value = \"7\" }]\n";
    let plants = Plants::parse(&text, &library).unwrap();
    let selected = plants
        .selected(Role::Planted, "debian 13", Some("v"))
        .unwrap();
    let ids: Vec<&str> = selected.iter().map(|(p, _)| p.check()).collect();
    assert_eq!(ids, ["accounts-pass-warn-age", "ssh-password-login"]);
}

/// The files that a machine has after its plant script, by path: the last content of each.
fn written(actions: &[&Action]) -> BTreeMap<String, String> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::WriteFile { path, content, .. } => Some((path.clone(), content.clone())),
            _ => None,
        })
        .collect()
}

/// The position of the only action that this finds.
fn only(actions: &[&Action], what: &str, found: impl Fn(&Action) -> bool) -> usize {
    let mut at = (0..actions.len()).filter(|i| found(actions[*i]));
    let first = at.next().unwrap_or_else(|| panic!("no action: {what}"));
    assert_eq!(at.next(), None, "{what}");
    first
}

/// Some plants change what another one plants, so their order counts. A change of `ip_forward` sets
/// `accept_redirects` of every interface, at the boot after it too. The installation of
/// systemd-coredump sets `fs.suid_dumpable`, and on Ubuntu it removes the crash reporter, whose
/// stand-in unit must come later.
#[test]
fn a_plant_comes_after_what_undoes_it() {
    let library = built_in();
    let plants = range_plants(&library);
    let variants: BTreeSet<&str> = plants.plants().iter().filter_map(Plant::variant).collect();
    let set = |name: &'static str| move |a: &Action| matches!(a, Action::Sysctl { key, .. } if key == name);
    for distribution in RELEASES {
        for role in [Role::Planted, Role::Clean] {
            let actions = plants.actions(role, distribution, None).unwrap();
            let forward = only(&actions, "ip_forward", set("net.ipv4.ip_forward"));
            for (i, action) in actions.iter().enumerate() {
                if matches!(action, Action::Sysctl { key, .. } if key.contains(".conf.") && !key.ends_with(".forwarding"))
                {
                    assert!(forward < i, "{role:?} {distribution} {action:?}");
                }
            }
            let files = written(&actions);
            let mut names = files.keys().filter(|p| p.starts_with("/etc/sysctl.d/"));
            let first = names.next().unwrap();
            assert!(files[first].contains("net.ipv4.ip_forward"), "{first}");
        }
        for variant in [None].into_iter().chain(variants.iter().map(|v| Some(*v))) {
            let actions = plants
                .actions(Role::Planted, distribution, variant)
                .unwrap();
            let install = only(
                &actions,
                "systemd-coredump",
                |a| matches!(a, Action::InstallPackage { name, .. } if name == "systemd-coredump"),
            );
            let dumpable = only(&actions, "suid_dumpable", set("fs.suid_dumpable"));
            assert!(install < dumpable, "{distribution} {variant:?}");
            let unit = only(
                &actions,
                "apport.service",
                |a| matches!(a, Action::WriteFile { path, .. } if path == "/etc/systemd/system/apport.service"),
            );
            assert!(install < unit, "{distribution} {variant:?}");
        }
    }
}

/// The values of the `sysctl` plants are those of the files and the running values that the actions
/// set, so a content and its value cannot differ.
#[test]
fn values_of_the_kernel_settings_match_the_actions() {
    let library = built_in();
    let plants = range_plants(&library);
    for role in [Role::Planted, Role::Clean] {
        let actions = plants.actions(role, "debian 13", None).unwrap();
        let files = written(&actions);
        let texts: Vec<&String> = files
            .iter()
            .filter(|(path, _)| path.starts_with("/etc/sysctl.d/"))
            .map(|(_, text)| text)
            .collect();
        for plant in plants.plants() {
            if !plant.check().starts_with("sysctl-") {
                continue;
            }
            let values = match role {
                Role::Planted => planted_values(plant),
                _ => clean_values(plant),
            };
            for (key, value) in values {
                let name = key.words[0].as_str();
                let got = if key.fact == Fact::SysctlPersisted {
                    protocol::parse::sysctl_d::persisted(name, &texts).unwrap()
                } else {
                    // The image has the running value 0 of the one key that no action sets.
                    let set = actions.iter().find_map(|a| match a {
                        Action::Sysctl { key, value } if key == name => Some(value.clone()),
                        _ => None,
                    });
                    set.unwrap_or_else(|| {
                        assert_eq!(name, "kernel.kexec_load_disabled");
                        "0".to_string()
                    })
                };
                assert_eq!(Some(got), value, "{role:?} {name}");
            }
        }
    }
}

/// The values of the mounts are those of the actions, so an option and its value cannot differ. Each
/// folder comes before the folders below it, and before a plant that writes a file below it or
/// installs a package, because the mount would hide a file that is written while the folder is copied.
#[test]
fn values_and_order_of_the_mounts_match_the_actions() {
    let library = built_in();
    let plants = range_plants(&library);
    for distribution in RELEASES {
        for role in [Role::Planted, Role::Clean] {
            let at = format!("{role:?} {distribution}");
            let selected = plants.selected(role, distribution, None).unwrap();
            // The options at each boot, by folder.
            let mut mounts: BTreeMap<&str, String> = BTreeMap::new();
            let mut others = false;
            for action in selected.iter().flat_map(|(_, actions)| *actions) {
                match action {
                    Action::SecondDisk { folder, options } => {
                        assert!(!others, "{at}: {folder} comes late");
                        let words = ["bind"].into_iter();
                        let words = words.chain(options.iter().map(String::as_str));
                        let words = words.collect::<Vec<_>>().join(",");
                        let below = |m: &&str| m.starts_with(&format!("{folder}/"));
                        assert!(!mounts.keys().any(below), "{at}: {folder}");
                        // The second plant of a folder changes nothing.
                        let first = mounts.entry(folder).or_insert(words.clone());
                        assert_eq!(*first, words, "{at}: {folder}");
                    }
                    Action::AppendLine { path, line } if path == "/etc/fstab" => {
                        let fields: Vec<&str> = line.split(' ').collect();
                        let options = fields[3].to_string();
                        assert_eq!(mounts.insert(fields[1], options), None, "{at}: {line}");
                    }
                    Action::Systemctl { unit, .. } if unit == "systemd-remount-fs.service" => {}
                    _ => others = true,
                }
            }
            assert_eq!(mounts.len(), 7, "{at}");
            for (plant, _) in &selected {
                for value in plant.values() {
                    if !matches!(value.key.fact, Fact::Mount | Fact::MountPersisted) {
                        continue;
                    }
                    let folder = protocol::tables::mount_point_of(&value.key.words[0]).unwrap();
                    let set = &mounts[folder];
                    let got = match role {
                        Role::Planted => value.planted.as_ref(),
                        _ => value.clean.as_ref(),
                    }
                    .unwrap();
                    if value.key.fact == Fact::MountPersisted {
                        assert_eq!(got, set, "{at} {folder}");
                        continue;
                    }
                    // findmnt prints the options in the order of the kernel, whatever the order of
                    // the line in /etc/fstab is.
                    let kernel = ["nosuid", "nodev", "noexec"];
                    let wanted = kernel
                        .into_iter()
                        .filter(|o| set.split(',').any(|w| w == *o));
                    let printed = got.split([' ', ',']).filter(|w| kernel.contains(w));
                    assert!(printed.eq(wanted), "{at} {folder}: {got}, but {set}");
                }
            }
        }
    }
}

/// Two plants change each banner file. After both, the text and the mode are those that the values
/// of both give.
#[test]
fn both_plants_of_a_banner_file_hold() {
    let library = built_in();
    let plants = range_plants(&library);
    for distribution in RELEASES {
        for role in [Role::Planted, Role::Clean] {
            // The text and the mode by path. A stock text that says nothing shows what the plants do.
            let stock = || ("Seawall\n".to_string(), "0644".to_string());
            let mut files = BTreeMap::from([
                ("/etc/issue".to_string(), stock()),
                ("/etc/issue.net".to_string(), stock()),
            ]);
            if distribution.starts_with("debian") {
                files.insert("/etc/motd".to_string(), stock());
            }
            let actions = plants.actions(role, distribution, None).unwrap();
            for action in actions {
                match action {
                    Action::WriteFile {
                        path,
                        content,
                        mode,
                        ..
                    } => {
                        files.insert(path.clone(), (content.clone(), mode.clone()));
                    }
                    Action::AppendLine { path, line } => {
                        if let Some((text, _)) = files.get_mut(path) {
                            text.push_str(&format!("{line}\n"));
                        }
                    }
                    Action::Chmod { path, mode } => {
                        if let Some(file) = files.get_mut(path) {
                            file.1 = mode.clone();
                        }
                    }
                    Action::Remove { path } => {
                        files.remove(path);
                    }
                    _ => {}
                }
            }
            for (id, path) in [
                ("issue", "/etc/issue"),
                ("issue_net", "/etc/issue.net"),
                ("motd", "/etc/motd"),
            ] {
                let file = files.get(path);
                let text = file.map(|(text, _)| protocol::parse::banner::os_info(id, text));
                let meta = file.map(|(_, mode)| format!("file {mode} root root"));
                let id = id.replace('_', "-");
                for (check, got) in [
                    (format!("boot-banner-{id}"), text.unwrap_or("absent")),
                    (format!("files-{id}"), meta.as_deref().unwrap_or("absent")),
                ] {
                    let selected = plants.selected(role, distribution, None).unwrap();
                    let (plant, _) = selected.iter().find(|(p, _)| p.check() == check).unwrap();
                    let values = match role {
                        Role::Planted => planted_values(plant),
                        _ => clean_values(plant),
                    };
                    let expected = values[0].1.as_deref();
                    assert_eq!(Some(got), expected, "{check} {role:?} {distribution}");
                }
            }
        }
    }
}

/// A PAM fixture as the package ships it: the fixtures of crates/protocol add an argument with a fake
/// secret to some rules.
fn without_fake_secrets(text: &str) -> String {
    let rules = text.lines().map(|line| {
        let (rule, _) = line
            .split_once(" passwd=seawall-fixture-secret-")
            .unwrap_or((line, ""));
        format!("{rule}\n")
    });
    rules.collect()
}

/// The value that the helper reads on a machine with these files. A PAM file that no plant writes
/// is the stock one of the distribution, from the fixtures of crates/protocol. The stock
/// `faillock.conf` and `pwquality.conf` set nothing.
fn value_on(files: &BTreeMap<String, String>, distribution: &str, key: &ReadKey) -> String {
    let words: Vec<&str> = key.words.iter().map(String::as_str).collect();
    match (key.fact, words.as_slice()) {
        (Fact::PamStack, [service]) => pam::stack(service, |name, _: Lookup| {
            let stock = repo()
                .join("crates/protocol/tests/fixtures/pam")
                .join(format!("{}.{name}", distribution.replace(' ', "-")));
            Ok(files
                .get(&format!("/etc/pam.d/{name}"))
                .cloned()
                .or_else(|| Some(without_fake_secrets(&fs::read_to_string(stock).ok()?))))
        }),
        (Fact::ConfigValue, [id, key]) => {
            let file = config_file(id).unwrap();
            let folders = file.drop_ins.iter().map(|f| format!("{f}/"));
            let folders: Vec<String> = folders.collect();
            let texts = Texts {
                main: file
                    .main
                    .debian
                    .iter()
                    .find_map(|path| files.get(*path))
                    .cloned(),
                drop_ins: files
                    .iter()
                    .filter(|(path, _)| folders.iter().any(|f| path.starts_with(f)))
                    .map(|(_, text)| text.clone())
                    .collect(),
                aide_version: None,
            };
            config::value(file, key, &texts, &mut |_| Ok(Vec::new()))
        }
        other => panic!("not a read of the login stack: {other:?}"),
    }
    .unwrap_or_else(|e| panic!("{key:?} on {distribution}: {e:?}"))
}

fn is_login_stack_read(key: &ReadKey) -> bool {
    matches!(key.fact, Fact::PamStack | Fact::ConfigValue)
}

/// The values of the plants of the login stack are what the parsers of the helper give for the
/// files that the plants write, so a content and its value cannot differ.
#[test]
fn values_of_the_login_stack_match_the_files() {
    let library = built_in();
    let plants = range_plants(&library);
    let variant = Some("pam-modules-off");
    let mut compared = BTreeSet::new();
    for distribution in RELEASES {
        let files = |role, variant| written(&plants.actions(role, distribution, variant).unwrap());
        let planted = files(Role::Planted, None);
        let clean = files(Role::Clean, None);
        let modules_off = files(Role::Planted, variant);
        for plant in plants.plants() {
            // `config_value` also reads files that are not of the login stack.
            if !plant.check().starts_with("pam-")
                || !plant.distributions().iter().any(|d| d == distribution)
            {
                continue;
            }
            for value in plant.values() {
                if !is_login_stack_read(&value.key) {
                    continue;
                }
                let at = format!("{} {:?} on {distribution}", plant.check(), plant.variant());
                let read = |files| Some(value_on(files, distribution, &value.key));
                if plant.variant().is_some() {
                    assert_eq!(plant.variant(), variant, "{at}");
                    assert_eq!(value.planted, read(&modules_off), "{at}");
                } else {
                    assert_eq!(value.clean, read(&clean), "{at}");
                    if plant.not_on_range().is_none() {
                        assert_eq!(value.planted, read(&planted), "{at}");
                    } else if plant.check() != "pam-unix-present" {
                        // The planted value of a check that only the variant plants.
                        assert_eq!(value.planted, read(&modules_off), "{at}");
                    }
                }
                compared.insert(plant.check().to_string());
            }
        }
    }
    let area = every_check(&library).into_iter();
    let area = area.filter(|c| c.area() == "pam");
    assert_eq!(compared, area.map(|c| c.id().to_string()).collect());
}

/// `pam-auth-update`, which the packages of PAM modules run, leaves the `common-*` files alone when
/// one has local changes. So each install of a package comes before the first write of these files.
/// Every write of one PAM file or of `faillock.conf` on a machine has the same content, except that a
/// variant replaces the files of the base plants.
#[test]
fn pam_files_are_written_after_the_installs_with_one_content() {
    let library = built_in();
    let plants = range_plants(&library);
    let machines = [Role::Planted, Role::Clean]
        .into_iter()
        .flat_map(|role| RELEASES.map(|d| (role, d)));
    for (role, distribution) in machines {
        let mut contents: BTreeMap<&str, &str> = BTreeMap::new();
        let mut installs = 0;
        for action in plants.actions(role, distribution, None).unwrap() {
            let at = format!("{} {distribution}: {action:?}", role.name());
            match action {
                Action::InstallPackage { name, .. } if name.starts_with("libpam-") => {
                    installs += 1;
                    let common = |path: &&str| path.starts_with("/etc/pam.d/common-");
                    assert!(!contents.keys().any(common), "{at}");
                }
                Action::WriteFile { path, content, .. }
                    if path.starts_with("/etc/pam.d/") || path.starts_with("/etc/security/") =>
                {
                    let first = contents.entry(path).or_insert(content);
                    assert_eq!(first, content, "{at}");
                }
                _ => {}
            }
        }
        let lastlog = role == Role::Clean && distribution == "debian 13";
        assert_eq!(installs, 1 + usize::from(lastlog));
        for name in ["common-auth", "common-password", "login"] {
            let path = format!("/etc/pam.d/{name}");
            assert!(contents.contains_key(path.as_str()), "{path}");
        }
    }
}

/// A plants file of one plant of ssh-password-login, with the keys given.
fn ssh_plant(keys: &str) -> String {
    format!("[[plant]]\ncheck = \"ssh-password-login\"\n{keys}\n")
}

const SSH_VALUES: &str = "values = [{ fact = \"ssh_password_login\", planted_value = \"enabled\", clean_value = \"disabled\" }]";

/// The values and one planted action: the keys of a base plant that loads.
const SSH_GOOD: &str = "planted = [{ action = \"append_line\", path = \"/etc/ssh/sshd_config\", line = \"PasswordAuthentication yes\" }]\nvalues = [{ fact = \"ssh_password_login\", planted_value = \"enabled\", clean_value = \"disabled\" }]";

/// Parses the text and returns the refusal's message, which must contain `expected`.
fn refused(library: &Library, text: &str, expected: &str) {
    let error = Plants::parse(text, library)
        .err()
        .unwrap_or_else(|| panic!("accepted:\n{text}"));
    assert!(
        error.message().contains(expected),
        "{expected:?} not in {:?}\n{text}",
        error.message()
    );
}

#[test]
fn format_refusals() {
    let library = built_in();
    let lib = &library;
    // A good file loads, with the distributions of the check by default.
    let good = Plants::parse(&ssh_plant(SSH_GOOD), lib).unwrap();
    assert_eq!(good.plants()[0].distributions(), RELEASES);
    refused(lib, "other = 1\n", "unknown field");
    refused(
        lib,
        &ssh_plant(&format!("{SSH_VALUES}\nextra = 1")),
        "unknown field",
    );
    refused(
        lib,
        "[[plant]]\ncheck = \"no-such-check\"\nvalues = []\n",
        "no-such-check: check: not a check of the library",
    );
    refused(
        lib,
        &ssh_plant(&format!("distributions = [\"debian 11\"]\n{SSH_VALUES}")),
        "distributions: the check does not run on \"debian 11\"",
    );
    refused(
        lib,
        &ssh_plant(&format!("distributions = []\n{SSH_VALUES}")),
        "distributions: needs one or more values",
    );
    refused(
        lib,
        &ssh_plant(&format!(
            "distributions = [\"debian 13\", \"debian 13\"]\n{SSH_VALUES}"
        )),
        "is repeated",
    );
    refused(
        lib,
        &ssh_plant(&format!("variant = \"Bad_Name\"\n{SSH_VALUES}")),
        "variant: does not match",
    );
    // The plant of a check with a pattern lists its releases.
    let release = |keys: &str| {
        format!(
            "[[plant]]\ncheck = \"boot-os-supported\"\nnot_on_range = \"r\"\n{keys}\nvalues = [{{ fact = \"os_release\", planted_value = \"debian 10\", clean_value = \"debian 13\" }}]\n"
        )
    };
    let good = Plants::parse(&release("distributions = [\"debian 13\"]"), lib).unwrap();
    assert_eq!(good.plants()[0].distributions(), ["debian 13"]);
    refused(lib, &release(""), "distributions: missing");
    refused(
        lib,
        &release("distributions = [\"debian *\"]"),
        "distributions: \"debian *\" is not one release",
    );
    refused(
        lib,
        &release("distributions = [\"fedora 40\"]"),
        "distributions: the check does not run on \"fedora 40\"",
    );
    // Two plants of the same check, variant and distribution.
    refused(
        lib,
        &format!(
            "{}{}",
            ssh_plant(SSH_GOOD),
            ssh_plant(&format!("distributions = [\"ubuntu 24.04\"]\n{SSH_GOOD}"))
        ),
        "another plant of the check lists \"ubuntu 24.04\"",
    );
    // Values: missing, extra, repeated, unprintable, a variant's clean value.
    refused(
        lib,
        &ssh_plant("values = []"),
        "values: no value of the read ssh_password_login",
    );
    refused(
        lib,
        &ssh_plant(
            "values = [{ fact = \"ssh_password_login\", planted_value = \"enabled\", clean_value = \"disabled\" }, { fact = \"ssh_password_login\", planted_value = \"enabled\", clean_value = \"disabled\" }]",
        ),
        "values[1]: ssh_password_login is repeated",
    );
    refused(
        lib,
        &ssh_plant(
            "values = [{ fact = \"account_state\", argument = \"guest\", planted_value = \"unlocked\", clean_value = \"absent\" }]",
        ),
        "account_state guest is not a read of the check",
    );
    refused(
        lib,
        &ssh_plant("values = [{ fact = \"no_fact\", planted_value = \"a\", clean_value = \"b\" }]"),
        "unknown fact",
    );
    for fact in Fact::ALL.iter().filter(|f| !f.is_implemented()) {
        let name = fact.name();
        let values =
            format!("values = [{{ fact = {name:?}, planted_value = \"a\", clean_value = \"b\" }}]");
        refused(lib, &ssh_plant(&values), &format!("unknown fact {name:?}"));
    }
    refused(
        lib,
        &ssh_plant(
            "values = [{ fact = \"ssh_password_login\", planted_value = \"yes\", clean_value = \"disabled\" }]",
        ),
        "values[0].planted_value: ssh_password_login cannot print \"yes\"",
    );
    refused(
        lib,
        &ssh_plant("values = [{ fact = \"ssh_password_login\", clean_value = \"disabled\" }]"),
        "values[0].planted_value: missing",
    );
    refused(
        lib,
        &ssh_plant("values = [{ fact = \"ssh_password_login\", planted_value = \"enabled\" }]"),
        "values[0].clean_value: missing",
    );
    refused(
        lib,
        &ssh_plant(
            "variant = \"v\"\nvalues = [{ fact = \"ssh_password_login\", planted_value = \"enabled\", clean_value = \"disabled\" }]",
        ),
        "a variant's plant has no clean value",
    );
    refused(
        lib,
        &ssh_plant(&format!("variant = \"v\"\nclean = []\n{SSH_VALUES}")),
        "clean: a variant's plant has no clean actions",
    );
    // A base plant without not_on_range needs a planted action.
    for keys in [SSH_VALUES, &format!("planted = []\n{SSH_VALUES}")] {
        refused(
            lib,
            &ssh_plant(keys),
            "planted: a plant without not_on_range needs one or more actions",
        );
    }
    // not_on_range.
    refused(
        lib,
        &ssh_plant(&format!("not_on_range = \" \"\n{SSH_VALUES}")),
        "not_on_range: needs a reason",
    );
    refused(
        lib,
        &ssh_plant(&format!(
            "not_on_range = \"r\"\nvariant = \"v\"\n{SSH_VALUES}"
        )),
        "a not_on_range plant has no variant",
    );
    refused(
        lib,
        &ssh_plant(&format!("not_on_range = \"r\"\nplanted = []\n{SSH_VALUES}")),
        "a not_on_range plant has no actions",
    );
    let not_on_range = Plants::parse(
        &ssh_plant(&format!("not_on_range = \"r\"\n{SSH_VALUES}")),
        lib,
    )
    .unwrap();
    assert_eq!(not_on_range.plants()[0].not_on_range(), Some("r"));
    // Actions.
    let action = |a: &str, expected: &str| {
        refused(
            lib,
            &ssh_plant(&format!("planted = [{a}]\n{SSH_VALUES}")),
            expected,
        );
    };
    for name in [
        "chown",
        "boot_kernel",
        "create_files",
        "move_aside",
        "crash_unit",
    ] {
        action(
            &format!("{{ action = \"{name}\" }}"),
            &format!("planted[0].action: {name} is not built yet"),
        );
    }
    action(
        "{ action = \"format_disk\" }",
        "unknown action \"format_disk\"",
    );
    action("{ path = \"/x\" }", "planted[0].action: missing");
    let write = |path: &str, mode: &str, owner: &str, content: &str| {
        format!(
            "{{ action = \"write_file\", path = \"{path}\", content = \"{content}\", mode = \"{mode}\", owner = \"{owner}\", group = \"root\" }}"
        )
    };
    action(
        &write("etc/x", "0644", "root", "a"),
        "planted[0].path: needs an absolute path",
    );
    action(&write("/etc/../x", "0644", "root", "a"), "planted[0].path");
    action(&write("/etc/x\\n", "0644", "root", "a"), "planted[0].path");
    for path in ["/", "/etc/x/"] {
        action(
            &write(path, "0644", "root", "a"),
            "planted[0].path: needs an absolute path with no .. part, no control character and no / at the end",
        );
        action(
            &format!("{{ action = \"append_line\", path = \"{path}\", line = \"a\" }}"),
            "planted[0].path: needs an absolute path with no .. part, no control character and no / at the end",
        );
    }
    action(&write("/etc/x", "644", "root", "a"), "planted[0].mode");
    action(&write("/etc/x", "0648", "root", "a"), "planted[0].mode");
    action(&write("/etc/x", "0644", "Root", "a"), "planted[0].owner");
    action(
        &write("/etc/x", "0644", "root", "\\u0000"),
        "planted[0].content",
    );
    action(
        "{ action = \"write_file\", path = \"/etc/x\", content = \"a\", mode = \"0644\", owner = \"root\" }",
        "missing field",
    );
    action(
        "{ action = \"write_file\", path = \"/etc/x\", content = \"a\", mode = \"0644\", owner = \"root\", group = \"root\", extra = 1 }",
        "unknown field",
    );
    action(
        "{ action = \"append_line\", path = \"/etc/x\", line = \"a\\nb\" }",
        "planted[0].line",
    );
    let chmod = |path: &str, mode: &str| {
        format!("{{ action = \"chmod\", path = \"{path}\", mode = \"{mode}\" }}")
    };
    for path in ["etc/x", "/etc/../x", "/etc/x/", "/", "/etc/x\\n"] {
        action(&chmod(path, "0644"), "planted[0].path");
    }
    for mode in ["644", "0648", "u+w", ""] {
        action(&chmod("/etc/x", mode), "planted[0].mode");
    }
    action("{ action = \"chmod\", path = \"/etc/x\" }", "missing field");
    for name in ["", "Sugroup", "-g", "a b"] {
        action(
            &format!("{{ action = \"groupadd\", name = \"{name}\" }}"),
            "planted[0].name",
        );
    }
    action(
        "{ action = \"groupadd\", name = \"g\", gid = 7 }",
        "unknown field",
    );
    for (key, value, field) in [
        ("net/ipv4/ip_forward", "0", "key"),
        ("-w", "0", "key"),
        ("kernel.sysrq", "1\\nkernel.panic = 1", "value"),
        ("kernel.sysrq", "", "value"),
        ("kernel.sysrq", "1 ", "value"),
    ] {
        action(
            &format!("{{ action = \"sysctl\", key = \"{key}\", value = \"{value}\" }}"),
            &format!("planted[0].{field}"),
        );
    }
    for module in ["", "usb/storage", "usb storage"] {
        action(
            &format!("{{ action = \"modprobe\", module = \"{module}\" }}"),
            "planted[0].module: is not a module name",
        );
    }
    action(
        "{ action = \"systemctl\", verb = \"stop\", unit = \"ssh.service\" }",
        "planted[0].verb",
    );
    action(
        "{ action = \"systemctl\", verb = \"enable-now\", unit = \"ssh\" }",
        "planted[0].unit",
    );
    action(
        "{ action = \"systemctl\", verb = \"mask\", unit = \"ssh.service\" }",
        "planted[0].verb: is not enable-now, disable, disable-now, try-reload-or-restart, mask-now or unmask",
    );
    action(
        "{ action = \"chmod\", path = \"etc/x\", mode = \"0777\" }",
        "planted[0].path: needs an absolute path",
    );
    action(
        "{ action = \"chmod\", path = \"/etc/x\", mode = \"777\" }",
        "planted[0].mode: needs four octal digits",
    );
    action("{ action = \"chmod\", path = \"/etc/x\" }", "missing field");
    for (keys, expected) in [
        (
            "folder = \"/usr\", options = []",
            "planted[0].folder: is not a folder",
        ),
        (
            "folder = \"/tmp\", options = [\"ro\"]",
            "planted[0].options: has a word that is not",
        ),
        (
            "folder = \"/tmp\", options = [\"nodev\", \"nodev\"]",
            "planted[0].options: has a word twice",
        ),
        ("folder = \"/tmp\"", "missing field"),
    ] {
        action(&format!("{{ action = \"second_disk\", {keys} }}"), expected);
    }
    let set_field = |path: &str, name: &str, field: usize, value: &str| {
        format!(
            "{{ action = \"set_field\", path = \"{path}\", name = \"{name}\", field = {field}, value = \"{value}\" }}"
        )
    };
    for path in [
        "/etc/gshadow",
        "/etc/passwd-",
        "etc/passwd",
        "/etc/../etc/passwd",
    ] {
        action(
            &set_field(path, "root", 2, "a"),
            "planted[0].path: is not /etc/passwd, /etc/shadow or /etc/group",
        );
    }
    for name in ["", "Root", "a b", "a:b"] {
        action(
            &set_field("/etc/passwd", name, 2, "a"),
            "planted[0].name: does not match",
        );
    }
    // Field 1 is the name, and each file has its own number of fields.
    for (path, fields) in [("/etc/passwd", 7), ("/etc/shadow", 9), ("/etc/group", 4)] {
        for field in [0, 1, fields + 1] {
            action(
                &set_field(path, "root", field, "a"),
                &format!("planted[0].field: needs a field from 2 to {fields}"),
            );
        }
        for field in [2, fields] {
            let text = format!(
                "planted = [{}]\n{SSH_VALUES}",
                set_field(path, "root", field, "")
            );
            Plants::parse(&ssh_plant(&text), lib).unwrap();
        }
    }
    for value in ["a:b", "a\\\\b", "a\\nb", "a\\u0000"] {
        action(
            &set_field("/etc/shadow", "root", 2, value),
            "planted[0].value: has a colon, a backslash or a control character",
        );
    }
    action(
        "{ action = \"set_field\", path = \"/etc/shadow\", name = \"root\", field = 2 }",
        "missing field",
    );
    for path in ["/", "/etc/x/", "etc/x", "/etc/../x", "/etc/x\\n"] {
        action(
            &format!("{{ action = \"remove\", path = \"{path}\" }}"),
            "planted[0].path",
        );
    }
    action(
        "{ action = \"remove\", path = \"/etc/x\", mode = \"0755\" }",
        "unknown field",
    );
    let useradd = |name: &str, uid: u32, shell: &str, password: &str| {
        format!(
            "{{ action = \"useradd\", name = \"{name}\", uid = {uid}, shell = \"{shell}\", password = \"{password}\" }}"
        )
    };
    action(
        &useradd("Guest", 2000, "/bin/sh", "empty"),
        "planted[0].name",
    );
    action(&useradd("guest", 999, "/bin/sh", "empty"), "planted[0].uid");
    action(
        &useradd("guest", 60000, "/bin/sh", "empty"),
        "planted[0].uid",
    );
    action(&useradd("guest", 2000, "sh", "empty"), "planted[0].shell");
    action(
        &useradd("guest", 2000, "/bin/sh", "locked"),
        "planted[0].password: locked is not built yet",
    );
    action(
        &useradd("guest", 2000, "/bin/sh", "secret"),
        "planted[0].password",
    );
    action(
        "{ action = \"install_package\", name = \"A\", version = \"1.0\" }",
        "planted[0].name",
    );
    action(
        "{ action = \"install_package\", name = \"libde265-0\", version = \"x1\" }",
        "planted[0].version",
    );
    action(
        "{ action = \"remove_package\", name = \"A\" }",
        "planted[0].name",
    );
    action(
        "{ action = \"remove_package\", name = \"ftp\", version = \"1.0\" }",
        "unknown field",
    );
    // Each built action loads.
    let all = format!(
        "planted = [{{ action = \"second_disk\", folder = \"/var/log/audit\", options = [\"nosuid\"] }}, {}, {{ action = \"append_line\", path = \"/etc/x\", line = \"it's 100% $HOME\" }}, {{ action = \"systemctl\", verb = \"enable-now\", unit = \"a@b.service\" }}, {}, {{ action = \"install_package\", name = \"libde265-0\", version = \"1:1.0-1\" }}, {{ action = \"systemctl\", verb = \"mask-now\", unit = \"a.target\" }}, {{ action = \"systemctl\", verb = \"unmask\", unit = \"a.target\" }}, {{ action = \"remove_package\", name = \"ftp\" }}, {{ action = \"chmod\", path = \"/home/guest\", mode = \"1777\" }}, {}, {{ action = \"groupadd\", name = \"sugroup\" }}, {{ action = \"systemctl\", verb = \"disable-now\", unit = \"a.service\" }}, {{ action = \"remove\", path = \"/etc/x\" }}, {{ action = \"sysctl\", key = \"kernel.printk\", value = \"4 4 1 7\" }}, {{ action = \"modprobe\", module = \"usb-storage\" }}]\n{SSH_VALUES}",
        write("/etc/x", "0644", "root", "a"),
        useradd("guest", 2000, "/bin/sh", "empty"),
        set_field("/etc/shadow", "root", 2, "it's a $1 & text"),
    );
    let loaded = Plants::parse(&ssh_plant(&all), lib).unwrap();
    assert_eq!(loaded.plants()[0].planted().len(), 16);
    assert!(matches!(
        &loaded.plants()[0].planted()[10],
        Action::SetField { path, name, field: 2, value }
            if path == "/etc/shadow" && name == "root" && value == "it's a $1 & text"
    ));
    // Each verb of systemctl loads.
    for (name, verb) in [
        ("enable-now", Verb::EnableNow),
        ("disable", Verb::Disable),
        ("disable-now", Verb::DisableNow),
        ("try-reload-or-restart", Verb::TryReloadOrRestart),
        ("mask-now", Verb::MaskNow),
        ("unmask", Verb::Unmask),
    ] {
        assert_eq!(verb.name(), name);
        let keys = format!(
            "planted = [{{ action = \"systemctl\", verb = \"{name}\", unit = \"a.timer\" }}]\n{SSH_VALUES}"
        );
        let loaded = Plants::parse(&ssh_plant(&keys), lib).unwrap();
        let unit = "a.timer".to_string();
        assert_eq!(
            loaded.plants()[0].planted(),
            [Action::Systemctl { verb, unit }]
        );
    }
}
