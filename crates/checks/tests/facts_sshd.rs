//! The checks that read the settings and the files of the SSH server and of the SSH client, on values of their facts.

use crate::common;

use std::collections::BTreeSet;
use std::fs;

use checks::{Class, Fact, Library, NoPlan, PlanInputs, ReadKey, State};

use common::{
    RELEASES, built_in, complete, evaluate, failed, get, item, key, repo, sshd::SSHD_CHECKS,
    state_of,
};

/// The state and the item keys of a built-in check that reads the files of one id. The check of the
/// host keys also reads the keys that the server uses, which are `in_use` here.
fn state_of_files(id: &str, fact: Fact, argument: &str, value: &str) -> (State, Vec<String>) {
    let check = get(&built_in(), id);
    let in_use = "/etc/ssh/ssh_host_ed25519_key file 0600 root root";
    let mut reads = vec![(key(fact, &[argument]), value)];
    if id == "ssh-host-private-keys" {
        reads.push((key(Fact::SshdHostKeys, &[]), in_use));
    }
    // The comparisons of the mode and the owner share one read.
    let needed: Vec<ReadKey> = reads.iter().map(|(read, _)| read.clone()).collect();
    assert_eq!(check.needed_reads(), needed, "{id}");
    // The helper does not perform the steps of these checks yet.
    assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
    let (state, reason, items) = state_of(&check, "debian 13", &reads);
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

/// The check of the host keys sees a weak key that the server uses at any path.
#[test]
fn a_weak_host_key_at_another_path_is_a_finding() {
    let check = get(&built_in(), "ssh-host-private-keys");
    let glob = key(Fact::GlobMeta, &["ssh_host_private_keys"]);
    let in_use = key(Fact::SshdHostKeys, &[]);
    let good = "/etc/ssh/ssh_host_ed25519_key file 0600 root root";
    let state = |on_glob: &str, on_server: &str| {
        let reads = [(glob.clone(), on_glob), (in_use.clone(), on_server)];
        let (state, reason, items) = state_of(&check, "debian 13", &reads);
        assert_eq!(reason, None, "{on_glob} {on_server}");
        (state, items)
    };
    let finding = |item: &str| (State::Finding, vec![item.to_string()]);
    assert_eq!(state(good, good), (State::Clean, vec![]));
    assert_eq!(
        state(good, "/srv/key file 0400 root ssl-cert"),
        (State::Clean, vec![])
    );
    for weak in [
        "file 0644 root root",
        "file 0640 root root",
        "file 0600 nobody root",
        "link 0777 root root",
        "file 0644 nobody root",
    ] {
        let in_use = format!("{good}\n/srv/key {weak}");
        assert_eq!(state(good, &in_use), finding("/srv/key"), "{weak}");
    }
    // A public key behind a HostKeyAgent looks like a private key that everyone can read.
    assert_eq!(
        state(good, "/srv/key.pub file 0644 root root"),
        finding("/srv/key.pub")
    );
    // A weak key at a standard path that the server uses is one item.
    let weak = good.replace("0600", "0644");
    assert_eq!(
        state(&weak, &weak),
        finding("/etc/ssh/ssh_host_ed25519_key")
    );
    // No file of the server's keys exists. The read takes no argument, so its item has no key.
    assert_eq!(state(good, "absent"), finding("sshd_host_keys"));
    // No key at a standard path stays a finding, also with a good key elsewhere.
    assert_eq!(
        state("absent", "/srv/key file 0600 root root"),
        finding("ssh_host_private_keys")
    );
    // An earlier helper does not know the keys of the server: never clean, and a finding when the
    // keys at the standard paths have one.
    for (on_glob, reason, want) in [
        (good, "helper_too_old", State::NotChecked),
        (&weak, "helper_too_old", State::Finding),
        (good, "read_failed", State::CheckFailed),
        (&weak, "read_failed", State::Finding),
    ] {
        let reads = [
            (glob.clone(), complete(on_glob)),
            (in_use.clone(), failed(reason)),
        ];
        let got = evaluate(&check, Some("debian 13"), &reads, &[]).state;
        assert_eq!(got, want, "{on_glob} {reason}");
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
        // A key at another path, and the item of a server with no file for its keys.
        (&keys, Some("/srv/key"), true),
        (&keys, None, true),
        (&keys, Some("srv/key"), false),
        (&keys, Some("sshd_host_keys"), false),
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
        let mut reads: Vec<ReadKey> = if keywords.is_empty() {
            vec![key(Fact::SshdMatchKeywords, &[])]
        } else {
            keywords
                .iter()
                .map(|k| key(Fact::SshdOption, &[k]))
                .collect()
        };
        if id == "ssh-x11-forwarding-off" {
            reads.push(key(Fact::PackageVersion, &["openssh-server"]));
            reads.push(key(Fact::SshdMatchKeywords, &[]));
        }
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

/// `sshd -T` prints the single options as they are written, also when `DisableForwarding yes` stops
/// the forwarding. That line stops TCP on every package, and X11 only from the fix of
/// CVE-2025-32728 on.
#[test]
fn disable_forwarding_counts_only_where_the_server_applies_it() {
    use State::{Clean, Finding};
    let library = built_in();
    let fixed = "1:10.0p1-7+deb13u4";
    // The release, the single option, disableforwarding, the package, the keyword that a `Match` block
    // sets, and the states of TCP and X11.
    #[rustfmt::skip]
    let rows = [
        // The block does not turn `DisableForwarding` off.
        ("debian 13", "yes", "yes", fixed, "x11forwarding", Clean, Clean),
        // The block can turn it off for its logins. TCP leaves that to `ssh-match-overrides`.
        ("debian 13", "yes", "yes", fixed, "disableforwarding", Clean, Finding),
        // `local` and `remote` are values of `AllowTcpForwarding` only.
        ("debian 13", "local", "no", fixed, "none", Finding, Finding),
        ("debian 13", "remote", "no", fixed, "none", Finding, Finding),
        ("debian 13", "yes", "yes", "1:9.9p2-1", "none", Clean, Finding),
        ("debian 12", "yes", "yes", "1:9.2p1-2+deb12u5", "none", Clean, Finding),
        ("debian 12", "yes", "yes", "1:9.2p1-2+deb12u6", "none", Clean, Clean),
        ("ubuntu 24.04", "yes", "yes", "1:9.6p1-3ubuntu13.10", "none", Clean, Finding),
        ("ubuntu 24.04", "yes", "yes", "1:9.6p1-3ubuntu13.11", "none", Clean, Clean),
        ("ubuntu 22.04", "yes", "yes", "1:8.9p1-3ubuntu0.12", "none", Clean, Finding),
        ("ubuntu 22.04", "yes", "yes", "1:8.9p1-3ubuntu0.13", "none", Clean, Clean),
        // Nothing says which server runs.
        ("debian 13", "yes", "yes", "not-installed", "none", Clean, Finding),
    ];
    for (release, option, disabled, version, block, tcp, x11) in rows {
        for (id, want) in [
            ("ssh-tcp-forwarding-off", tcp),
            ("ssh-x11-forwarding-off", x11),
        ] {
            let check = get(&library, id);
            let values: Vec<(ReadKey, &str)> = check
                .needed_reads()
                .into_iter()
                .map(|read| {
                    let value = match (read.fact, read.words.first().map(String::as_str)) {
                        (Fact::PackageVersion, _) => version,
                        (Fact::SshdMatchKeywords, _) => block,
                        (_, Some("disableforwarding")) => disabled,
                        _ => option,
                    };
                    (read, value)
                })
                .collect();
            let (state, reason, _) = state_of(&check, release, &values);
            assert_eq!(
                (state, reason),
                (want, None),
                "{id} {release} {option} {disabled} {version} {block}"
            );
        }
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
