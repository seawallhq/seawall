//! The argument forms at their edges, and the argument check of each fact.

use protocol::args::{
    ArgError, valid_account_name, valid_addresses, valid_distribution, valid_guard_delay,
    valid_log_path, valid_package_name, valid_plan_id, valid_port, valid_port_list,
    valid_sshd_keyword, valid_unit_name,
};
use protocol::facts::Fact;
use protocol::tables::{CONFIG_FILES, CONFIG_KEYS, ConfigParser};
use protocol::{GUARD_DELAY_SECONDS, PLAN_ID_MAX_LEN};

#[test]
fn account_names() {
    let longest = format!("a{}", "b".repeat(31));
    let over = format!("a{}", "b".repeat(32));
    for name in ["admin", "_x", "seawall-read", "a1_-", "a", longest.as_str()] {
        assert!(valid_account_name(name), "{name:?}");
    }
    for name in [
        "",
        over.as_str(),
        "Admin",
        "1admin",
        "-admin",
        "admin;",
        "ad min",
    ] {
        assert!(!valid_account_name(name), "{name:?}");
    }
}

#[test]
fn ports() {
    for port in ["1", "22", "65535"] {
        assert!(valid_port(port), "{port:?}");
    }
    for port in [
        "", "0", "65536", "022", "1a", "-1", "99999", "100000", " 22", "22 ", "+22",
    ] {
        assert!(!valid_port(port), "{port:?}");
    }
}

#[test]
fn port_lists() {
    let ports = |n: u32| {
        let list: Vec<String> = (1..=n).map(|p| p.to_string()).collect();
        list.join(",")
    };
    let (most, over) = (ports(64), ports(65));
    for list in ["-", "22", "22,443", "65535,1", most.as_str()] {
        assert!(valid_port_list(list), "{list:?}");
    }
    for list in [
        "",
        ",",
        "22,",
        ",22",
        "22,,443",
        "0",
        "22,0",
        "22,65536",
        "022",
        "22, 443",
        "22 443",
        "-,22",
        "--",
        "22-443",
        over.as_str(),
    ] {
        assert!(!valid_port_list(list), "{list:?}");
    }
}

#[test]
fn log_paths() {
    // The limit of 200 counts the characters after /var/log/.
    let longest = format!("/var/log/{}", "a".repeat(200));
    let over = format!("/var/log/{}", "a".repeat(201));
    assert_eq!((longest.len(), over.len()), (209, 210));
    for path in [
        "/var/log/auth.log",
        "/var/log/a",
        "/var/log/app/App_1-x.log",
        "/var/log/wtmp.1",
        "/var/log/wtmp/app.log",
        "/var/log/.hidden",
        longest.as_str(),
    ] {
        assert!(valid_log_path(path), "{path:?}");
    }
    for path in [
        "",
        "/var/log",
        "/var/log/",
        "var/log/a",
        "/var/logs/a",
        "/etc/shadow",
        "/var/log/../x",
        "/var/log/a/../../x",
        "/var/log/a..b",
        "/var/log/a b",
        "/var/log/a\n",
        "/var/log/a*",
        "/var/log/app/",
        "/var/log//a",
        "/var/log/a//b",
        "/var/log/./a",
        "/var/log/a/.",
        "/var/log/wtmp",
        "/var/log/btmp",
        "/var/log/lastlog",
        "/var/log/app/lastlog",
        "/var/log//wtmp",
        "/var/log/./wtmp",
        over.as_str(),
    ] {
        assert!(!valid_log_path(path), "{path:?}");
    }
}

#[test]
fn package_names() {
    let long = "a".repeat(200);
    for name in ["libc6", "g++", "a.b-c", "0ad", "ab", long.as_str()] {
        assert!(valid_package_name(name), "{name:?}");
    }
    for name in ["", "a", "Libc6", "-x", "+x", "lib c", "x_y", "x/y"] {
        assert!(!valid_package_name(name), "{name:?}");
    }
}

#[test]
fn sshd_keywords() {
    let longest = "a".repeat(41);
    let over = "a".repeat(42);
    for keyword in ["ab", "a1", "permitrootlogin", longest.as_str()] {
        assert!(valid_sshd_keyword(keyword), "{keyword:?}");
    }
    for keyword in [
        "",
        "a",
        over.as_str(),
        "1ab",
        "PermitRootLogin",
        "permit_root",
        "permit-root",
        "permit root",
        " banner",
        "banner\n",
    ] {
        assert!(!valid_sshd_keyword(keyword), "{keyword:?}");
    }
}

#[test]
fn unit_names() {
    let longest = format!("{}.service", "a".repeat(128));
    let over = format!("{}.service", "a".repeat(129));
    for name in [
        "a.service",
        "x.socket",
        "x.timer",
        "x.mount",
        "x.path",
        "ctrl-alt-del.target",
        "-.mount",
        "getty@tty1.service",
        "a:b_C.9.service",
        "a.target.service",
        "a@b@c.service",
        longest.as_str(),
    ] {
        assert!(valid_unit_name(name), "{name:?}");
    }
    for name in [
        "",
        "service",
        ".service",
        "ssh",
        "ssh.",
        "ssh.slice",
        "ssh.Service",
        "ssh.service.d",
        // A template with no instance.
        "getty@.service",
        "@.service",
        "ssh.service ",
        "a/b.service",
        "a\\x2db.service",
        "a b.service",
        "a\nb.service",
        "ssh.service\n",
        "caf\u{e9}.service",
        over.as_str(),
    ] {
        assert!(!valid_unit_name(name), "{name:?}");
    }
}

#[test]
fn plan_ids() {
    let longest = "a".repeat(PLAN_ID_MAX_LEN);
    let over = "a".repeat(PLAN_ID_MAX_LEN + 1);
    for id in ["p1", "A_1-b", "_", "_a", "none", longest.as_str()] {
        assert!(valid_plan_id(id), "{id:?}");
    }
    for id in [
        "",
        over.as_str(),
        "0abc",
        "300",
        "-a",
        "-p",
        "a/b",
        "..",
        ".",
        ".p1",
        "p 1",
        "p1\n",
    ] {
        assert!(!valid_plan_id(id), "{id:?}");
    }
}

#[test]
fn guard_delays() {
    assert_eq!(GUARD_DELAY_SECONDS, 30..=3600);
    for delay in ["30", "31", "300", "3599", "3600"] {
        assert!(valid_guard_delay(delay), "{delay:?}");
    }
    for delay in [
        "", "0", "29", "3601", "030", "0300", "30.0", "-30", "+30", " 30", "30 ", "99999", "1e3",
    ] {
        assert!(!valid_guard_delay(delay), "{delay:?}");
    }
    for delay in ["30", "300", "3600"] {
        assert!(
            !valid_plan_id(delay),
            "a guard delay passes as a plan id: {delay}"
        );
    }
}

#[test]
fn distributions() {
    for ok in ["debian 13", "ubuntu 24.04", "opensuse-leap 15.6", "a_b 1"] {
        assert!(valid_distribution(ok), "{ok:?}");
    }
    for bad in [
        "",
        "debian",
        "debian13",
        " debian 13",
        "debian 13 ",
        "debian  13",
        "Debian 13",
        "debian 13 trixie",
        "debian\t13",
        "debian 1/3",
        "debian ",
        " 13",
    ] {
        assert!(!valid_distribution(bad), "{bad:?}");
    }
}

#[test]
fn refused_address_lists() {
    let seventeen = (1..=17)
        .map(|i| format!("10.0.0.{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sixteen = (1..=16)
        .map(|i| format!("10.0.0.{i}"))
        .collect::<Vec<_>>()
        .join(",");
    for list in [
        "10.0.0.256",
        "10.0.0",
        "010.0.0.1",
        "10.0.0.1/33",
        "10.0.0.0/0",
        "10.0.0.1/8",
        "10.0.0.0/08",
        "10.0.0.1/",
        "10.0.0.0.1",
        "::/0",
        "2001:DB8::1",
        "2001:db8:::1",
        "2001:db8::1::2",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8::",
        "::ffff:10.0.0.1",
        "2001:db8::/129",
        "2001:db8::1/64",
        "2001:0db8::1",
        "2001:db8::12345",
        ":1::",
        "10.0.0.1,",
        ",10.0.0.1",
        "10.0.0.1,,10.0.0.2",
        seventeen.as_str(),
        "any",
        "",
        "10.0.0.1/32/1",
        "10.0.0.1, 10.0.0.2",
        " 10.0.0.1",
    ] {
        assert!(!valid_addresses(list), "{list:?}");
    }
    for list in [
        "10.0.0.1",
        "10.0.0.0/8,fd00::/8",
        "0.0.0.0/1",
        "::1",
        "::/1",
        "2001:db8::/32",
        "1:2:3:4:5:6:7::",
        "1:2:3:4:5:6:7:8",
        "fe80::1:0/112",
        sixteen.as_str(),
    ] {
        assert!(valid_addresses(list), "{list:?}");
    }
}

#[test]
fn fact_arguments() {
    let none: &[&str] = &[];
    let one = |w: &'static str| vec![w];
    let cases: [(Fact, Option<&str>, &str); 28] = [
        (Fact::SshPasswordLogin, None, ""),
        (Fact::AccountState, Some("admin"), "Admin"),
        (Fact::Listening, Some("22"), "022"),
        (Fact::PackageVersion, Some("openssh-server"), "Libc6"),
        (Fact::HelperChecksum, None, ""),
        (Fact::Pending, None, ""),
        (Fact::OsRelease, None, ""),
        (Fact::ApproverKeys, None, ""),
        (Fact::SshdOption, Some("banner"), "Banner"),
        (Fact::SshdMatchKeywords, None, ""),
        (Fact::ListeningPorts, None, ""),
        (Fact::FirewallInput, None, ""),
        (Fact::SeawallTables, None, ""),
        (Fact::Unit, Some("ssh.service"), "ssh"),
        (Fact::ActiveUnits, None, ""),
        (Fact::FileMeta, Some("passwd"), "bin_dirs"),
        (Fact::GlobMeta, Some("bin_dirs"), "passwd"),
        (Fact::PamStack, Some("login"), "sshd"),
        (Fact::Limits, Some("core"), "Core"),
        (Fact::Accounts, None, ""),
        (Fact::Groups, None, ""),
        (Fact::Shells, None, ""),
        (Fact::RootPath, None, ""),
        (Fact::ShellSettings, None, ""),
        (Fact::SudoDefaults, None, ""),
        (Fact::SudoRules, None, ""),
        (Fact::PackageVersions, None, ""),
        (Fact::AptSources, None, ""),
    ];
    for (fact, good, bad) in cases {
        match good {
            Some(word) => {
                assert_eq!(
                    fact.check_arguments(none),
                    Err(ArgError::Count {
                        expected: 1,
                        got: 0
                    }),
                    "{fact:?}"
                );
                assert_eq!(fact.check_arguments(&one(word)), Ok(()), "{fact:?}");
                assert_eq!(
                    fact.check_arguments(&[word, word]),
                    Err(ArgError::Count {
                        expected: 1,
                        got: 2
                    }),
                    "{fact:?}"
                );
                assert_eq!(
                    fact.check_arguments(&[bad]),
                    Err(ArgError::Form { index: 1 }),
                    "{fact:?}"
                );
            }
            None => {
                assert_eq!(fact.check_arguments(none), Ok(()), "{fact:?}");
                assert_eq!(
                    fact.check_arguments(&["x"]),
                    Err(ArgError::Count {
                        expected: 0,
                        got: 1
                    }),
                    "{fact:?}"
                );
                assert_eq!(
                    fact.check_arguments(&["x", "y"]),
                    Err(ArgError::Count {
                        expected: 0,
                        got: 2
                    }),
                    "{fact:?}"
                );
            }
        }
    }
}

/// `config_value` takes a file id and one of the keys of that file, checked as a pair.
#[test]
fn config_value_arguments() {
    let check = |words: &[&str]| Fact::ConfigValue.check_arguments(words);
    for (id, key) in CONFIG_KEYS {
        assert_eq!(check(&[id, key]), Ok(()), "{id} {key}");
    }
    for file in CONFIG_FILES {
        for (_, key) in CONFIG_KEYS {
            let listed = CONFIG_KEYS.contains(&(file.id, key));
            assert_eq!(check(&[file.id, key]).is_ok(), listed, "{} {key}", file.id);
        }
        // Every file has a key but these two.
        let has_key = CONFIG_KEYS.iter().any(|(id, _)| *id == file.id);
        assert_eq!(has_key, !matches!(file.id, "grub_defaults" | "limits"));
        assert_eq!(has_key, file.parser != ConfigParser::NoKey, "{}", file.id);
    }
    for (words, got) in [
        (vec![], 0),
        (vec!["faillock"], 1),
        (vec!["faillock", "deny", "deny"], 3),
    ] {
        assert_eq!(check(&words), Err(ArgError::Count { expected: 2, got }));
    }
    for (id, key, index) in [
        ("shadow", "deny", 1),
        ("/etc/security/faillock.conf", "deny", 1),
        ("Faillock", "deny", 1),
        ("", "deny", 1),
        ("faillock\t", "deny", 1),
        ("faillock", "root_unlock_time", 2),
        ("faillock", "Deny", 2),
        ("faillock", "", 2),
        ("faillock", "deny\t", 2),
        ("faillock", "minlen", 2),
        ("rsyslog", "$filecreatemode", 2),
        ("aide", "/usr/sbin/auditd", 2),
        ("limits", "core", 2),
        ("grub_defaults", "GRUB_CMDLINE_LINUX", 2),
    ] {
        assert_eq!(
            check(&[id, key]),
            Err(ArgError::Form { index }),
            "{id} {key}"
        );
    }
}

#[test]
fn pam_stack_and_limits_arguments() {
    for service in ["common-auth", "common-password", "login", "su"] {
        assert_eq!(
            Fact::PamStack.check_arguments(&[service]),
            Ok(()),
            "{service}"
        );
    }
    for service in [
        "",
        "sshd",
        "Login",
        "../login",
        "/etc/pam.d/login",
        "login\t",
    ] {
        let got = Fact::PamStack.check_arguments(&[service]);
        assert_eq!(got, Err(ArgError::Form { index: 1 }), "{service:?}");
    }
    for item in ["as", "core", "maxsyslogins", "abcdefghijklmnop"] {
        assert_eq!(Fact::Limits.check_arguments(&[item]), Ok(()), "{item}");
    }
    for item in [
        "",
        "a",
        "abcdefghijklmnopq",
        "Core",
        "c0re",
        "co re",
        "core\t",
        "-core",
    ] {
        let got = Fact::Limits.check_arguments(&[item]);
        assert_eq!(got, Err(ArgError::Form { index: 1 }), "{item:?}");
    }
}

#[test]
fn errors_name_the_position_only() {
    assert_eq!(
        ArgError::Count {
            expected: 1,
            got: 2
        }
        .to_string(),
        "takes 1 argument, got 2"
    );
    assert_eq!(
        ArgError::Form { index: 2 }.to_string(),
        "argument 2 does not have its form"
    );
}
