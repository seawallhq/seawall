//! Tests of the plants of the test range: range/plants.toml loads against the built-in library,
//! every check has a plant for each release it lists, or for each release of the range that its
//! pattern covers, and every check is a finding on its
//! planted values and clean on its clean values. A new check needs a plant, and no new test code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use checks::plants::{Action, Plant, Plants, Role};
use checks::{Check, Context, Library, ReadKey, ReadOutcome, RequirementState, State};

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
    for check in every_check(&library) {
        for distribution in releases.iter().copied().filter(|r| check.runs_on(r)) {
            let base = plants
                .plants()
                .iter()
                .filter(|p| {
                    p.check() == check.id()
                        && p.variant().is_none()
                        && p.distributions().contains(distribution)
                })
                .count();
            assert_eq!(
                base,
                1,
                "{}: needs one plant (or not_on_range) in range/plants.toml for {distribution}",
                check.id()
            );
        }
    }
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
        "default-account-unlocked",
        "management-port-public",
        "package-below-fixed",
        "firewall-default-drop",
        "firewall-loopback-only-local",
        "firewall-open-ports-ruled",
        "firewall-unexpected-listener",
        "firewall-seawall-tables-loaded",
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
    ];
    for distribution in RELEASES {
        for role in [Role::Planted, Role::Clean] {
            assert_eq!(checks_of(role, distribution, None), base, "{distribution}");
        }
    }
    // The checks that only a variant plants have no base plant on a machine.
    // The variant comes before the first plant that writes an entry of an account file.
    let at = base
        .iter()
        .position(|id| *id == "accounts-password-shadowed")
        .unwrap();
    for (variant, check) in [
        ("ufw-allow-ssh", "firewall-ufw-rate-limit"),
        ("two-managers", "firewall-one-manager"),
        ("os-release-old", "boot-os-supported"),
    ] {
        for distribution in RELEASES {
            let checks = checks_of(Role::Planted, distribution, Some(variant));
            assert_eq!(checks[..at], base[..at], "{variant} {distribution}");
            assert_eq!(checks[at], check, "{variant} {distribution}");
            assert_eq!(checks[at + 1..], base[at..], "{variant} {distribution}");
        }
    }
    // The variant's plant replaces the base plant of its check.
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
    assert_eq!(variants.len(), 4);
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
        "remove",
        "sysctl",
        "modprobe",
        "second_disk",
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
        "planted[0].verb: is not enable-now, try-reload-or-restart, mask-now or unmask",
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
        "planted = [{}, {{ action = \"append_line\", path = \"/etc/x\", line = \"it's 100% $HOME\" }}, {{ action = \"systemctl\", verb = \"enable-now\", unit = \"a@b.service\" }}, {}, {{ action = \"install_package\", name = \"libde265-0\", version = \"1:1.0-1\" }}, {{ action = \"systemctl\", verb = \"mask-now\", unit = \"a.target\" }}, {{ action = \"systemctl\", verb = \"unmask\", unit = \"a.target\" }}, {{ action = \"remove_package\", name = \"ftp\" }}, {{ action = \"chmod\", path = \"/home/guest\", mode = \"1777\" }}, {}, {{ action = \"groupadd\", name = \"sugroup\" }}]\n{SSH_VALUES}",
        write("/etc/x", "0644", "root", "a"),
        useradd("guest", 2000, "/bin/sh", "empty"),
        set_field("/etc/shadow", "root", 2, "it's a $1 & text"),
    );
    let loaded = Plants::parse(&ssh_plant(&all), lib).unwrap();
    assert_eq!(loaded.plants()[0].planted().len(), 11);
    assert!(matches!(
        &loaded.plants()[0].planted()[9],
        Action::SetField { path, name, field: 2, value }
            if path == "/etc/shadow" && name == "root" && value == "it's a $1 & text"
    ));
}
