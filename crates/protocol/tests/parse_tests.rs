//! The parsers of the helper's facts: each on the captured outputs of the four range machines,
//! and each rule of the shell helper it ports on inline cases.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use protocol::facts::{Fact, FieldForm, MAX_OUTPUT, ValueForm};
use protocol::parse::approvers::{self, ApproversError};
use protocol::parse::apt_sources::{Format, apt_sources, source_format};
use protocol::parse::cgroup::unit;
use protocol::parse::dpkg_status::{PackageVersion, package_version, package_versions};
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::nft_input::{RuledPorts, firewall_input, seawall_tables};
use protocol::parse::os_release;
use protocol::parse::passwd_shadow::{
    self, AccountContext, Letter, account_state, accounts_value, expiry, group_name, groups_value,
    owner_name, status_letter,
};
use protocol::parse::shell_settings::{
    self, LoginFiles, environment_path, login_defs_value, read_script, root_folders,
    root_path_value, uid_min,
};
use protocol::parse::ss::{Listening, Socket, listening, sockets};
use protocol::parse::sshd::{
    Effective, MAX_INCLUDE_DEPTH, MatchFlags, effective, match_flags, match_keywords, option,
    password_login,
};
use protocol::parse::sudoers;
use protocol::parse::systemd_show::{self, active_units};
use protocol::parse::{FileMeta, ParseError};
use protocol::sshsig::PublicKey;

const TOKEN: &str = "seawall-fixture-secret";
const MACHINES: [&str; 4] = [
    "debian-planted",
    "debian-clean",
    "ubuntu-planted",
    "ubuntu-clean",
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn fixture(module: &str, name: &str) -> String {
    let path = fixtures().join(module).join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The files of a fixture folder whose names start with the prefix, sorted.
fn fixture_names(module: &str, prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fixtures().join(module))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix))
        .collect();
    names.sort();
    names
}

fn planted(machine: &str) -> bool {
    machine.ends_with("-planted")
}

/// An expand function over a map of patterns to file texts. A pattern not in the map matches no
/// file. The patterns it got are kept in order.
fn expander<'a>(
    files: &'a HashMap<&'a str, Vec<String>>,
    seen: &'a mut Vec<String>,
) -> impl FnMut(&str) -> Result<Vec<String>, ParseError> + 'a {
    move |pattern| {
        seen.push(pattern.to_string());
        Ok(files.get(pattern).cloned().unwrap_or_default())
    }
}

/// The drop-ins of a machine in the sshd fixtures, under the pattern that its main file includes.
fn drop_ins(machine: &str) -> HashMap<&'static str, Vec<String>> {
    let texts: Vec<String> = fixture_names("sshd", &format!("{machine}.sshd_config.d."))
        .iter()
        .map(|n| fixture("sshd", n))
        .collect();
    HashMap::from([("/etc/ssh/sshd_config.d/*.conf", texts)])
}

/// The fact value of ssh_password_login from the sshd fixtures of a machine.
fn ssh_value(machine: &str) -> (&'static str, Vec<String>) {
    let global = effective(&fixture("sshd", &format!("{machine}.sshd-T"))).unwrap();
    let files = drop_ins(machine);
    let mut seen = Vec::new();
    let flags = match_flags(
        &fixture("sshd", &format!("{machine}.sshd_config")),
        expander(&files, &mut seen),
    )
    .unwrap();
    (password_login(global, flags), seen)
}

// --- The fixtures -----------------------------------------------------------------------------

#[test]
fn fixtures_os_release() {
    for machine in MACHINES {
        let r =
            os_release::parse(&fixture("os_release", &format!("{machine}.os-release"))).unwrap();
        let want = if machine.starts_with("debian") {
            "debian 13"
        } else {
            "ubuntu 24.04"
        };
        assert_eq!(r.value(), want, "{machine}");
        assert!(Fact::OsRelease.can_print(&r.value()));
    }
}

#[test]
fn fixtures_ssh_password_login() {
    for machine in MACHINES {
        let global = effective(&fixture("sshd", &format!("{machine}.sshd-T"))).unwrap();
        assert_eq!(global.password, planted(machine), "{machine}");
        let (value, seen) = ssh_value(machine);
        let want = if planted(machine) {
            "enabled"
        } else {
            "disabled"
        };
        assert_eq!(value, want, "{machine}");
        assert_eq!(seen, ["/etc/ssh/sshd_config.d/*.conf"], "{machine}");
        assert!(Fact::SshPasswordLogin.can_print(value));
    }
}

/// The keywords that the `ssh` area of the catalogue reads, and three with a value of another form,
/// with the exact values of both distributions.
#[test]
fn fixtures_sshd_option() {
    const DEBIAN_CIPHERS: &str = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr";
    const UBUNTU_CIPHERS: &str = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com";
    const MACS: &str = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1";
    const DEBIAN_KEX: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521";
    const UBUNTU_KEX: &str = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256";
    const HOST_KEYS: &str =
        "/etc/ssh/ssh_host_rsa_key\n/etc/ssh/ssh_host_ecdsa_key\n/etc/ssh/ssh_host_ed25519_key";
    // The keyword, its value on Debian and its value on Ubuntu.
    let cases = [
        ("allowusers", "unset", "unset"),
        ("allowgroups", "unset", "unset"),
        ("denyusers", "unset", "unset"),
        ("denygroups", "unset", "unset"),
        ("ciphers", DEBIAN_CIPHERS, UBUNTU_CIPHERS),
        ("permitemptypasswords", "no", "no"),
        ("gssapiauthentication", "no", "no"),
        ("hostbasedauthentication", "no", "no"),
        ("ignorerhosts", "yes", "yes"),
        ("kexalgorithms", DEBIAN_KEX, UBUNTU_KEX),
        ("logingracetime", "120", "120"),
        ("macs", MACS, MACS),
        ("maxauthtries", "6", "6"),
        ("maxstartups", "10:30:100", "10:30:100"),
        ("pubkeyauthentication", "yes", "yes"),
        ("permitrootlogin", "without-password", "without-password"),
        ("allowtcpforwarding", "yes", "yes"),
        ("usepam", "yes", "yes"),
        ("x11forwarding", "yes", "yes"),
        ("permituserenvironment", "no", "no"),
        ("loglevel", "INFO", "INFO"),
        ("banner", "none", "none"),
        ("clientalivecountmax", "3", "3"),
        ("clientaliveinterval", "120", "0"),
        ("maxsessions", "10", "10"),
        ("x11uselocalhost", "yes", "yes"),
        ("hostkey", HOST_KEYS, HOST_KEYS),
        ("acceptenv", "LANG\nLC_*\nCOLORTERM\nNO_COLOR", "LANG\nLC_*"),
        ("refuseconnection", "no", "unset"),
        (
            "listenaddress",
            "[::]:22\n0.0.0.0:22",
            "[::]:22\n0.0.0.0:22",
        ),
        (
            "authorizedkeysfile",
            ".ssh/authorized_keys .ssh/authorized_keys2",
            ".ssh/authorized_keys .ssh/authorized_keys2",
        ),
        ("setenv", "set", "set"),
        ("subsystem", "set", "set"),
        ("forcecommand", "none", "none"),
        ("authorizedkeyscommand", "none", "none"),
        ("authorizedprincipalscommand", "none", "none"),
    ];
    for machine in MACHINES {
        let dump = fixture("sshd", &format!("{machine}.sshd-T"));
        for (keyword, debian, ubuntu) in cases {
            let want = if machine.starts_with("debian") {
                debian
            } else {
                ubuntu
            };
            let value = option(&dump, keyword).unwrap();
            assert_eq!(value, want, "{machine} {keyword}");
            assert!(Fact::SshdOption.can_print(&value), "{machine} {keyword}");
        }
    }
}

#[test]
fn fixtures_sshd_match_keywords() {
    for machine in MACHINES {
        let files = drop_ins(machine);
        let mut seen = Vec::new();
        let value = match_keywords(
            &fixture("sshd", &format!("{machine}.sshd_config")),
            expander(&files, &mut seen),
        )
        .unwrap();
        assert_eq!(value, "none", "{machine}");
        assert_eq!(seen, ["/etc/ssh/sshd_config.d/*.conf"], "{machine}");
        assert!(Fact::SshdMatchKeywords.can_print(&value));
    }
}

#[test]
fn fixtures_account_state() {
    let mut count = 0;
    for machine in MACHINES {
        for name in fixture_names("passwd_shadow", &format!("{machine}.passwd-S.")) {
            let account = name.rsplit('.').next().unwrap();
            let letter = status_letter(&fixture("passwd_shadow", &name), account).unwrap();
            let shadow = fixture("passwd_shadow", &format!("{machine}.shadow.{account}"));
            let e = expiry(&shadow, account).unwrap();
            let (want_letter, want_state) = match account {
                "guest" => (Letter::P, "unlocked"),
                "root" => (Letter::L, "unlocked"),
                other => panic!("an account with no expected value: {other}"),
            };
            assert_eq!(letter, want_letter, "{name}");
            assert_eq!(e, None, "{name}");
            let state = account_state(letter, e, 20_806);
            assert_eq!(state, want_state, "{name}");
            assert!(Fact::AccountState.can_print(state));
            count += 1;
        }
        let guest = fixture_names("passwd_shadow", &format!("{machine}.passwd-S.guest"));
        assert_eq!(
            guest.len(),
            usize::from(planted(machine)),
            "{machine}: the planted account"
        );
    }
    assert_eq!(count, 6);
}

#[test]
fn fixtures_package_version() {
    let want = [
        ("debian-planted", "1.0.15-1+deb13u2"),
        ("debian-clean", "1.1.3-0+deb13u1"),
        ("ubuntu-planted", "1.0.15-1build3"),
        ("ubuntu-clean", "1.0.15-1ubuntu0.2"),
    ];
    for (machine, version) in want {
        let v = package_version(&fixture(
            "dpkg_status",
            &format!("{machine}.dpkg.libde265-0"),
        ))
        .unwrap();
        assert_eq!(
            v,
            PackageVersion::Installed(version.to_string()),
            "{machine}"
        );
        let ssh = package_version(&fixture(
            "dpkg_status",
            &format!("{machine}.dpkg.openssh-server"),
        ))
        .unwrap();
        assert!(matches!(ssh, PackageVersion::Installed(_)), "{machine}");
        // dpkg-query printed nothing on stdout and exited 1, which the helper reads as
        // not-installed before any parsing. The empty output gives the same value.
        let absent = package_version(&fixture(
            "dpkg_status",
            &format!("{machine}.dpkg.seawall-fixture-absent"),
        ))
        .unwrap();
        assert_eq!(absent, PackageVersion::NotInstalled, "{machine}");
        for v in [&v, &ssh, &absent] {
            assert!(
                Fact::PackageVersion.can_print(v.value()),
                "{machine}: {v:?}"
            );
        }
    }
}

#[test]
fn fixtures_listening() {
    for machine in MACHINES {
        let ss = fixture("ss", &format!("{machine}.ss"));
        let ruleset = fixture("nft", &format!("{machine}.nft"));
        assert_eq!(
            listening(&ss, 22).unwrap(),
            Listening::NonLocal { v4: true, v6: true },
            "{machine}"
        );
        assert_eq!(
            listening(&ss, 53).unwrap(),
            Listening::LocalOnly,
            "{machine}"
        );
        let www = listening(&ss, 8080).unwrap();
        if planted(machine) {
            assert_eq!(
                www,
                Listening::NonLocal {
                    v4: true,
                    v6: false
                },
                "{machine}"
            );
        } else {
            assert_eq!(www, Listening::NotListening, "{machine}");
        }
        for (port, v4, v6) in [(22, true, true), (8080, true, false)] {
            let fw = firewall(&ruleset, port, v4, v6).unwrap();
            assert_eq!(fw, Firewall::Allowed, "{machine}");
            let value = format!("non-local firewall={}", fw.name());
            assert!(Fact::Listening.can_print(&value));
        }
    }
}

/// The output of one unit from the fixture that holds many: the block with this `Id`.
fn unit_block(name: &str, id: &str) -> String {
    let text = fixture("systemd_show", name);
    let blocks: Vec<&str> = text
        .split("\n\n")
        .filter(|block| block.lines().any(|l| l == format!("Id={id}")))
        .collect();
    assert_eq!(blocks.len(), 1, "{name}: {id}");
    format!("{}\n", blocks[0])
}

#[test]
fn fixtures_unit() {
    for (id, debian, ubuntu) in [
        // The block that holds the fake secret.
        ("avahi-daemon.service", "not-found", "not-found"),
        ("ssh.service", "enabled active", "disabled active"),
        ("cron.service", "not-found", "enabled active"),
        ("apt-daily.timer", "masked inactive", "masked inactive"),
        ("systemd-journald.service", "static active", "static active"),
        ("tmp.mount", "static active", "not-found"),
        // The block of `ctrl-alt-del.target`, an alias.
        ("reboot.target", "disabled inactive", "disabled inactive"),
    ] {
        for (name, want) in [
            ("debian-clean.units", debian),
            ("ubuntu-clean.units", ubuntu),
        ] {
            assert_eq!(
                systemd_show::unit(&unit_block(name, id)).as_deref(),
                Ok(want),
                "{name} {id}"
            );
        }
    }
    for name in ["debian-clean.units", "ubuntu-clean.units"] {
        let text = fixture("systemd_show", name);
        let mut count = 0;
        for block in text.split("\n\n") {
            let value = systemd_show::unit(block).unwrap();
            assert!(Fact::Unit.can_print(&value), "{name}: {value}");
            count += 1;
        }
        assert_eq!(count, 55, "{name}");
    }
}

#[test]
fn fixtures_active_units() {
    for (name, count, escaped) in [
        (
            "debian-clean.active-services",
            40,
            r"systemd-fsck@dev-disk-by\x2dpartuuid-083b0276\x2de603\x2d4f0b\x2da94e\x2d727e30dcf611.service oneshot active exited 0",
        ),
        (
            "ubuntu-clean.active-services",
            59,
            r"systemd-fsck@dev-disk-by\x2dlabel-BOOT.service oneshot active exited 0",
        ),
    ] {
        let value = active_units(&fixture("systemd_show", name)).unwrap();
        let lines: Vec<&str> = value.split('\n').collect();
        assert_eq!(lines.len(), count, "{name}");
        assert!(lines.contains(&escaped), "{name}");
        assert!(lines.is_sorted_by_key(|l| l.split(' ').next()), "{name}");
        assert!(Fact::ActiveUnits.can_print(&value), "{name}");
    }
}

/// Every parsed fixture file outside dpkg_status and ss, and the made files of apt_sources with
/// credentials, hold a fake secret. No parser output or error, on any fixture file, holds one.
#[test]
fn fixtures_hold_no_secret_in_any_output() {
    let mut files = 0;
    for module in [
        "os_release",
        "sshd",
        "passwd_shadow",
        "shell_settings",
        "dpkg_status",
        "ss",
        "nft",
        "systemd_show",
    ] {
        for name in fixture_names(module, "") {
            let text = fixture(module, &name);
            if module != "dpkg_status" && module != "ss" {
                assert!(text.contains(TOKEN), "{module}/{name} holds no {TOKEN}");
            }
            let mut outputs = vec![
                format!("{:?}", os_release::parse(&text)),
                format!("{:?}", effective(&text)),
                format!("{:?}", match_flags(&text, |_| Ok(Vec::new()))),
                format!("{:?}", match_keywords(&text, |_| Ok(Vec::new()))),
                format!("{:?}", status_letter(&text, "guest")),
                format!("{:?}", status_letter(&text, "root")),
                format!("{:?}", expiry(&text, "guest")),
                format!("{:?}", expiry(&text, "root")),
                format!("{:?}", package_version(&text)),
                format!("{:?}", package_versions(&text, &[])),
                format!("{:?}", package_versions(&text, std::slice::from_ref(&text))),
                format!("{:?}", one_line(&text)),
                format!("{:?}", deb822(&text)),
                format!("{:?}", listening(&text, 22)),
                format!("{:?}", firewall(&text, 22, true, true)),
                format!("{:?}", sockets(&text)),
                format!("{:?}", unit(&text)),
                format!("{:?}", firewall_input(&text)),
                format!(
                    "{:?}",
                    RuledPorts::read(&text).map(|r| r.has(&socket("tcp", 22, false, V4, &[])))
                ),
                format!("{:?}", seawall_tables(&text, &tables(&["seawall-p1"]))),
                format!("{:?}", active_units(&text)),
                format!("{:?}", systemd_show::unit(&text)),
                format!("{:?}", accounts(&text, &text, &text)),
                format!("{:?}", passwd_shadow::shadow(&text)),
                format!(
                    "{:?}",
                    passwd_shadow::group(&text).and_then(|g| groups_value(&g))
                ),
                format!("{:?}", uid_min(&text)),
                format!("{:?}", login_defs_value(&text, "ENV_SUPATH")),
                format!("{:?}", root_folders(&text, &text)),
                shell_settings::shells(&text),
                shell_settings::shell_settings(&LoginFiles {
                    profile: text.clone(),
                    bash_bashrc: text.clone(),
                    profile_d: vec![("a.sh".to_string(), text.clone())],
                    root_profile: text.clone(),
                    root_bashrc: text.clone(),
                }),
            ];
            // `unit` reads one block, and the secret is in the first one.
            if let Some((first, _)) = text.split_once("\n\n") {
                outputs.push(format!("{:?}", systemd_show::unit(first)));
            }
            if let Err(e) = os_release::parse(&text) {
                outputs.push(e.to_string());
            }
            for keyword in text.lines().filter_map(|l| l.split_whitespace().next()) {
                outputs.push(format!("{:?}", option(&text, keyword)));
            }
            for out in outputs {
                assert!(!out.contains(TOKEN), "{module}/{name}: {out}");
            }
            files += 1;
        }
    }
    // The other parsers do not read these files, and `shells` prints any line that starts with `/`.
    for name in fixture_names("apt_sources", "") {
        let text = fixture("apt_sources", &name);
        if name.starts_with("made.credentials.") {
            assert!(text.contains(TOKEN), "apt_sources/{name} holds no {TOKEN}");
        }
        for out in [one_line(&text), deb822(&text), package_versions(&text, &[])] {
            assert!(!format!("{out:?}").contains(TOKEN), "{name}: {out:?}");
        }
        files += 1;
    }
    assert!(files >= 100, "{files} fixture files");
}

// --- os_release ---------------------------------------------------------------------------------

#[test]
fn os_release_reads() {
    for (text, want) in [
        ("ID=debian\nVERSION_ID=13\n", "debian 13"),
        (
            "ID_LIKE=debian\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
            "ubuntu 24.04",
        ),
        ("ID='debian'\nVERSION_ID='13'", "debian 13"),
        (
            "# c\n\n  \t\nVERSION=\"13 (trixie)\"\nID=debian\nVERSION_ID=13\n",
            "debian 13",
        ),
        // A key after a blank is not a key.
        ("ID=debian\n ID=ubuntu\nVERSION_ID=13\n", "debian 13"),
        ("  # ID=ubuntu\nID=debian\nVERSION_ID=13\n", "debian 13"),
    ] {
        let r = os_release::parse(text).unwrap();
        assert_eq!(r.value(), want, "{text:?}");
        assert!(Fact::OsRelease.can_print(&r.value()));
    }
}

#[test]
fn os_release_refuses() {
    let more = "/etc/os-release: ID or VERSION_ID appears more than once";
    let form = "/etc/os-release: ID or VERSION_ID is not of the form ^[a-z0-9._-]+$";
    for (text, why) in [
        ("", "/etc/os-release: no ID line"),
        (
            "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nID=debian\n",
            "/etc/os-release: no VERSION_ID line",
        ),
        ("VERSION_ID=13\n", "/etc/os-release: no ID line"),
        ("ID=debian\nID=ubuntu\nVERSION_ID=13\n", more),
        ("ID=debian\nVERSION_ID=13\nVERSION_ID=14\n", more),
        ("ID=Debian\nVERSION_ID=13\n", form),
        ("ID=\"debian linux\"\nVERSION_ID=13\n", form),
        ("ID=debian\nVERSION_ID=\n", form),
        ("ID=\"debian'\nVERSION_ID=13\n", form),
        ("ID=debian\r\nVERSION_ID=13\r\n", form),
        // A repeated key comes before a bad form, as in the shell.
        ("ID=Debian\nID=ubuntu\nVERSION_ID=13\n", more),
    ] {
        assert_eq!(os_release::parse(text), Err(ParseError(why)), "{text:?}");
    }
}

// --- sshd ---------------------------------------------------------------------------------------

const SSHD_T_FORM: &str =
    "sshd -T printed no single passwordauthentication, kbdinteractiveauthentication or usepam line";
const LINE_FORM: &str = "an sshd configuration line has an unexpected form";

fn sshd_t(p: &str, k: &str, u: &str) -> String {
    format!(
        "port 22\npasswordauthentication {p}\nkbdinteractiveauthentication {k}\nusepam {u}\nbanner none\n"
    )
}

#[test]
fn sshd_effective() {
    assert_eq!(
        effective(&sshd_t("no", "yes", "no")).unwrap(),
        Effective {
            password: false,
            kbd_interactive: true,
            use_pam: false
        }
    );
    for text in [
        "".to_string(),
        "passwordauthentication no\nkbdinteractiveauthentication no\n".to_string(),
        format!("{}passwordauthentication no\n", sshd_t("no", "no", "yes")),
        format!("{}usepam yes\n", sshd_t("no", "no", "yes")),
        sshd_t("No", "no", "yes"),
        sshd_t("no", "without-password", "yes"),
        "passwordauthentication\nkbdinteractiveauthentication no\nusepam yes\n".to_string(),
    ] {
        assert_eq!(effective(&text), Err(ParseError(SSHD_T_FORM)), "{text:?}");
    }
}

#[test]
fn sshd_password_login() {
    let none = MatchFlags::default();
    for (p, k, u, want) in [
        (true, true, true, "enabled"),
        (true, true, false, "enabled"),
        (true, false, true, "enabled"),
        (true, false, false, "enabled"),
        (false, true, true, "enabled"),
        (false, true, false, "disabled"),
        (false, false, true, "disabled"),
        (false, false, false, "disabled"),
    ] {
        let g = Effective {
            password: p,
            kbd_interactive: k,
            use_pam: u,
        };
        assert_eq!(password_login(g, none), want, "{p} {k} {u}");
    }
    let password = MatchFlags {
        password_yes: true,
        kbd_yes: false,
    };
    let kbd = MatchFlags {
        password_yes: false,
        kbd_yes: true,
    };
    let g = |k, u| Effective {
        password: false,
        kbd_interactive: k,
        use_pam: u,
    };
    assert_eq!(password_login(g(false, false), password), "enabled");
    assert_eq!(password_login(g(false, true), kbd), "enabled");
    assert_eq!(password_login(g(false, false), kbd), "disabled");
}

fn flags(main: &str) -> Result<MatchFlags, ParseError> {
    match_flags(main, |_| Ok(Vec::new()))
}

#[test]
fn sshd_match_flags_lines() {
    let p = MatchFlags {
        password_yes: true,
        kbd_yes: false,
    };
    let k = MatchFlags {
        password_yes: false,
        kbd_yes: true,
    };
    let none = MatchFlags::default();
    for (text, want) in [
        ("PasswordAuthentication yes\n", none),
        ("Match User x\nPasswordAuthentication yes\n", p),
        ("Match User x\n  PasswordAuthentication=yes\n", p),
        ("Match User x\nPasswordAuthentication = \"YES\"\n", p),
        ("Match User x\nPASSWORDAUTHENTICATION\tyes # c\n", p),
        ("Match User x\nPasswordAuthentication no\n", none),
        ("Match User x\nKbdInteractiveAuthentication yes\n", k),
        ("Match User x\nChallengeResponseAuthentication yes\r\n", k),
        (
            "Match=all\nchallengeresponseauthentication \"yes\" extra\n",
            k,
        ),
        ("Match User x\nSKeyAuthentication yes\n", k),
        ("Match User x\nSKeyAuthentication no\n", none),
        ("SKeyAuthentication yes\n", none),
        ("# Match User x\nPasswordAuthentication yes\n", none),
        ("\n   \n#c\nPort 22\n", none),
    ] {
        assert_eq!(flags(text), Ok(want), "{text:?}");
    }
    for text in [
        "!Port 22\n",
        "Port\n",
        "Port=\n",
        "Port   \n",
        "Port\"22\"\n",
        "Include \"\"\n",
        "Include a\"b\n",
        "Include \"a\n",
    ] {
        assert_eq!(flags(text), Err(ParseError(LINE_FORM)), "{text:?}");
    }
    assert_eq!(
        flags("Match all\nInclude /etc/ssh/x\n"),
        Err(ParseError("an Include line inside a Match block"))
    );
}

#[test]
fn sshd_match_flags_includes() {
    let files: HashMap<&str, Vec<String>> = HashMap::from([
        (
            "/etc/ssh/sshd_config.d/*.conf",
            vec![
                "Port 22\n".to_string(),
                "Match User guest\nPasswordAuthentication yes\n".to_string(),
            ],
        ),
        (
            "/etc/ssh/rel.conf",
            vec!["Match all\nKbdInteractiveAuthentication yes\n".to_string()],
        ),
        (
            "/etc/ssh/inmatch",
            vec!["Match all\nInclude /x\n".to_string()],
        ),
    ]);
    // A drop-in sets password_yes in its Match block. The Match of a file ends with that file.
    let mut seen = Vec::new();
    let got = match_flags(
        "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n",
        expander(&files, &mut seen),
    );
    assert_eq!(
        got,
        Ok(MatchFlags {
            password_yes: true,
            kbd_yes: false
        })
    );
    assert_eq!(seen, ["/etc/ssh/sshd_config.d/*.conf"]);
    // A relative pattern is under /etc/ssh/. A pattern with no file is skipped. Quotes are removed.
    let mut seen = Vec::new();
    let got = match_flags(
        "Include rel.conf \"none/*.conf\"\n",
        expander(&files, &mut seen),
    );
    assert_eq!(
        got,
        Ok(MatchFlags {
            password_yes: false,
            kbd_yes: true
        })
    );
    assert_eq!(seen, ["/etc/ssh/rel.conf", "/etc/ssh/none/*.conf"]);
    // An Include before a bad line is followed first: its error comes first, as in the shell.
    let mut seen = Vec::new();
    let got = match_flags("Include inmatch\n!bad\n", expander(&files, &mut seen));
    assert_eq!(got, Err(ParseError("an Include line inside a Match block")));
    // A good value before a bad one on the same line is followed first too.
    let mut seen = Vec::new();
    let got = match_flags("Include inmatch \"\"\n", expander(&files, &mut seen));
    assert_eq!(got, Err(ParseError("an Include line inside a Match block")));
    let mut seen = Vec::new();
    let got = match_flags("Include rel.conf \"\"\n", expander(&files, &mut seen));
    assert_eq!(got, Err(ParseError(LINE_FORM)));
    assert_eq!(seen, ["/etc/ssh/rel.conf"]);
    // An error of expand is passed on.
    let got = match_flags("Include x\n", |_| {
        Err(ParseError("an sshd configuration file cannot be read"))
    });
    assert_eq!(
        got,
        Err(ParseError("an sshd configuration file cannot be read"))
    );
}

/// A chain of files /etc/ssh/d1 to /etc/ssh/d<n>, each including the next. The main file is depth 0.
fn include_chain(n: usize) -> Result<MatchFlags, ParseError> {
    let mut files: HashMap<String, Vec<String>> = HashMap::new();
    for i in 1..=n {
        let text = if i == n {
            "Match all\nPasswordAuthentication yes\n".to_string()
        } else {
            format!("Include d{}\n", i + 1)
        };
        files.insert(format!("/etc/ssh/d{i}"), vec![text]);
    }
    match_flags("Include d1\n", |p| {
        Ok(files.get(p).cloned().unwrap_or_default())
    })
}

#[test]
fn sshd_include_depth() {
    assert_eq!(MAX_INCLUDE_DEPTH, 16);
    assert_eq!(
        include_chain(16),
        Ok(MatchFlags {
            password_yes: true,
            kbd_yes: false
        })
    );
    assert_eq!(
        include_chain(17),
        Err(ParseError("Include lines nest too deep"))
    );
    // A loop is cut at the same depth.
    let looped = match_flags("Include self\n", |_| Ok(vec!["Include self\n".to_string()]));
    assert_eq!(looped, Err(ParseError("Include lines nest too deep")));
}

#[test]
fn sshd_option_values() {
    let read = |lines: &str, keyword: &str| option(&format!("port 22\n{lines}"), keyword);
    let ok = |v: &str| Ok(v.to_string());
    // One value per line, in the order of the output, blanks at both ends cut.
    assert_eq!(
        read(
            "allowgroups b c\nbanner none\nallowgroups a\n",
            "allowgroups"
        ),
        ok("b c\na")
    );
    assert_eq!(read("port 2222\n", "port"), ok("22\n2222"));
    assert_eq!(
        read(" banner \t /etc/issue  x \t\n", "banner"),
        ok("/etc/issue  x")
    );
    // A keyword with no line, and one that is the start or the end of another.
    for keyword in ["nosuchkeyword", "permitrootlogi", "rootlogin", "no"] {
        assert_eq!(
            read("permitrootlogin no\n", keyword),
            ok("unset"),
            "{keyword}"
        );
    }
    // The five keywords whose value can hold a credential.
    for keyword in [
        "setenv",
        "forcecommand",
        "authorizedkeyscommand",
        "authorizedprincipalscommand",
        "subsystem",
    ] {
        for (lines, want) in [
            (format!("{keyword} {TOKEN}-1 x\n"), "set"),
            (format!("{keyword} {TOKEN}-1\n{keyword} {TOKEN}-2\n"), "set"),
            (format!("{keyword} none\n{keyword} {TOKEN}-1\n"), "set"),
            (format!("{keyword} none {TOKEN}-1\n"), "set"),
            // The words are commands here, and `set` does not read as not set.
            (format!("{keyword} unset\n"), "set"),
            (format!("{keyword} absent\n"), "set"),
            (format!("{keyword} not-found\n"), "set"),
            (format!("{keyword} none\n"), "none"),
            (String::new(), "unset"),
        ] {
            assert_eq!(read(&lines, keyword), ok(want), "{lines:?}");
        }
    }
}

#[test]
fn sshd_option_refuses() {
    let err = |why| Err(ParseError(why));
    let no_port = "sshd -T printed no port line";
    for text in [
        "",
        "\n",
        "banner none\n",
        "Port 22\nbanner none\n",
        "portx 22\n",
    ] {
        assert_eq!(option(text, "banner"), err(no_port), "{text:?}");
        assert_eq!(option(text, "allowusers"), err(no_port), "{text:?}");
    }
    let no_value = "sshd -T printed a line of the keyword with no value";
    for text in [
        "port 22\nbanner\n",
        "port 22\nbanner \t\n",
        "banner none\nbanner\nport 22",
    ] {
        assert_eq!(option(text, "banner"), err(no_value), "{text:?}");
    }
    assert_eq!(option("port 22\nsetenv\n", "setenv"), err(no_value));
    // A value that would read as not set although it is set.
    let not_set = "the value of the keyword is a word that reads as not set";
    for keyword in ["allowusers", "allowgroups", "denyusers", "denygroups"] {
        for word in ["unset", "absent", "not-found", "none"] {
            for text in [
                format!("port 22\n{keyword} {word}\n"),
                format!("port 22\n{keyword} admins\n{keyword} {word}\n"),
                format!("port 22\n{keyword} {word}\n{keyword} admins\n"),
            ] {
                assert_eq!(option(&text, keyword), err(not_set), "{text:?}");
            }
        }
        // A name that only holds one of the words, or has it in another case, is a value.
        for name in ["nonestaff", "None", "none@192.0.2.1", "unset-users"] {
            let text = format!("port 22\n{keyword} {name}\n");
            assert_eq!(option(&text, keyword), Ok(name.to_string()), "{text:?}");
        }
    }
    for word in ["unset", "absent", "not-found"] {
        let text = format!("port 22\nbanner {word}\n");
        assert_eq!(option(&text, "banner"), err(not_set), "{text:?}");
    }
    // Elsewhere `sshd -T` prints `none` for no value.
    assert_eq!(
        option("port 22\nbanner none\n", "banner"),
        Ok("none".to_string())
    );
}

fn keywords(main: &str) -> Result<String, ParseError> {
    match_keywords(main, |_| Ok(Vec::new()))
}

#[test]
fn sshd_match_keywords_lines() {
    for (text, want) in [
        ("", "none"),
        ("PermitRootLogin yes\n", "none"),
        ("Match User x\n", "none"),
        ("# Match User x\nPermitRootLogin yes\n", "none"),
        ("Match User x\n# PermitRootLogin yes\n", "none"),
        (
            "Port 22\nMatch User x\n  PermitRootLogin yes\n",
            "permitrootlogin",
        ),
        ("Match all\nBanner none\n", "banner"),
        (
            "Match User x\nX11Forwarding=no\nBANNER\tnone\r\n",
            "banner\nx11forwarding",
        ),
        // Two blocks in one file: a Match line is never listed.
        (
            "Match User x\nX11Forwarding no\nBanner none\nMatch Group y\nBanner /x\nAllowTcpForwarding no\n",
            "allowtcpforwarding\nbanner\nx11forwarding",
        ),
        // The old names, each alone and together with the name that sshd -T prints.
        (
            "Match all\nChallengeResponseAuthentication yes\n",
            "kbdinteractiveauthentication",
        ),
        (
            "Match all\nSKeyAuthentication yes\nKbdInteractiveAuthentication no\n",
            "kbdinteractiveauthentication",
        ),
        (
            "Match all\nPubkeyAcceptedKeyTypes ssh-ed25519\n",
            "pubkeyacceptedalgorithms",
        ),
        (
            "Match all\nHostbasedAcceptedKeyTypes ssh-ed25519\n",
            "hostbasedacceptedalgorithms",
        ),
    ] {
        assert_eq!(keywords(text), Ok(want.to_string()), "{text:?}");
        assert!(Fact::SshdMatchKeywords.can_print(want), "{want:?}");
    }
}

#[test]
fn sshd_match_keywords_includes() {
    let files: HashMap<&str, Vec<String>> = HashMap::from([(
        "/etc/ssh/d/*.conf",
        vec![
            "Match User a\nX11Forwarding no\nBanner none\n".to_string(),
            "MaxAuthTries 3\nMatch User b\nPermitRootLogin yes\nBanner /x\n".to_string(),
        ],
    )]);
    let mut seen = Vec::new();
    // A Match block ends with its file, so the lines after the Include are global.
    assert_eq!(
        match_keywords(
            "Include d/*.conf\nUsePAM yes\n",
            expander(&files, &mut seen)
        ),
        Ok("banner\npermitrootlogin\nx11forwarding".to_string())
    );
    assert_eq!(seen, ["/etc/ssh/d/*.conf"]);
}

#[test]
fn sshd_match_keywords_refuses() {
    for text in [
        "!Port 22\n",
        "Match all\nBanner\n",
        "Match\n",
        "Include \"\"\n",
        // No keyword of sshd: the word that means no keyword, and words outside the form.
        "Match all\nNone x\n",
        "Match all\nX y\n",
        "Match all\n1ab y\n",
        &format!("Match all\n{} y\n", "a".repeat(42)),
    ] {
        assert_eq!(keywords(text), Err(ParseError(LINE_FORM)), "{text:?}");
    }
    assert_eq!(
        keywords("Match all\nInclude /etc/ssh/x\n"),
        Err(ParseError("an Include line inside a Match block"))
    );
    assert_eq!(
        match_keywords("Include self\n", |_| Ok(vec!["Include self\n".to_string()])),
        Err(ParseError("Include lines nest too deep"))
    );
    assert_eq!(
        match_keywords("Include x\n", |_| Err(ParseError(
            "an sshd configuration file cannot be read"
        ))),
        Err(ParseError("an sshd configuration file cannot be read"))
    );
}

// --- passwd_shadow ------------------------------------------------------------------------------

#[test]
fn passwd_status_letter() {
    let form = Err(ParseError("passwd -S printed an unexpected form"));
    assert_eq!(
        status_letter("guest L 2026-01-01 0 99999 7 -1\n", "guest"),
        Ok(Letter::L)
    );
    assert_eq!(status_letter("guest P\n\n", "guest"), Ok(Letter::P));
    assert_eq!(
        status_letter("guest\tNP 2026-01-01", "guest"),
        Ok(Letter::Np)
    );
    for text in [
        "",
        "guest\n",
        "guest L\nguest L\n",
        "guest L\n\nx\n",
        "user L\n",
        "guest LK\n",
        "guest l\n",
    ] {
        assert_eq!(status_letter(text, "guest"), form, "{text:?}");
    }
}

#[test]
fn shadow_expiry() {
    let form = Err(ParseError("cannot read the expiry date"));
    let line = |f8: &str| format!("guest:{TOKEN}-1:20000:0:99999:7::{f8}:\n");
    assert_eq!(expiry(&line(""), "guest"), Ok(None));
    assert_eq!(expiry(&line("0"), "guest"), Ok(Some(0)));
    assert_eq!(expiry(&line("123456789"), "guest"), Ok(Some(123_456_789)));
    for f8 in ["1234567890", "12a", "-1", " 1"] {
        assert_eq!(expiry(&line(f8), "guest"), form, "{f8:?}");
    }
    for text in [
        "guest:x:1:0:99999:7:::\n".to_string().replace(":::", "::"),
        "guest:x:1:0:99999:7::::\n".to_string(),
        line("").replace("guest", "user"),
        format!("{}{}", line(""), line("")),
        String::new(),
    ] {
        let got = expiry(&text, "guest");
        assert_eq!(got, form, "{text:?}");
        assert!(!format!("{got:?}").contains(TOKEN));
    }
}

#[test]
fn account_states() {
    assert_eq!(account_state(Letter::L, Some(100), 100), "locked");
    assert_eq!(account_state(Letter::L, Some(100), 99), "unlocked");
    assert_eq!(account_state(Letter::L, Some(100), 101), "locked");
    assert_eq!(account_state(Letter::L, Some(1), 1), "locked");
    assert_eq!(account_state(Letter::L, Some(0), 100), "unlocked");
    assert_eq!(account_state(Letter::L, None, 100), "unlocked");
    assert_eq!(account_state(Letter::P, Some(1), 100), "unlocked");
    assert_eq!(account_state(Letter::Np, Some(1), 100), "unlocked");
}

// --- dpkg_status --------------------------------------------------------------------------------

#[test]
fn dpkg_package_version() {
    let state = Err(ParseError(
        "the package is in a state other than installed, not installed or config files",
    ));
    let form = Err(ParseError(
        "the installed versions differ or have an unexpected form",
    ));
    let v = |s: &str| Ok(PackageVersion::Installed(s.to_string()));
    for st in [
        "installed",
        "triggers-pending",
        "triggers-awaited",
        "half-configured",
        "unpacked",
    ] {
        assert_eq!(
            package_version(&format!("{st} 1.0-1\n")),
            v("1.0-1"),
            "{st}"
        );
    }
    assert_eq!(
        package_version("not-installed \nconfig-files 1.0-1\n"),
        Ok(PackageVersion::NotInstalled)
    );
    assert_eq!(package_version(""), Ok(PackageVersion::NotInstalled));
    assert_eq!(
        package_version("\n\ninstalled 1:2.0~rc1+b2-1\n\n"),
        v("1:2.0~rc1+b2-1")
    );
    assert_eq!(
        package_version("installed 1.0-1\nconfig-files 0.9\nunpacked 1.0-1\n"),
        v("1.0-1")
    );
    assert_eq!(package_version("installed 1.0-1\nunpacked 1.0-2\n"), form);
    assert_eq!(package_version("installed\n"), form);
    assert_eq!(package_version("installed 1.0 x\n"), form);
    assert_eq!(package_version("installed 1.0_1\n"), form);
    assert_eq!(package_version("half-installed 1.0-1\n"), state);
    assert_eq!(
        package_version("installed 1.0-1\nhalf-installed 1.0-1\n"),
        state
    );
    assert_eq!(PackageVersion::NotInstalled.value(), "not-installed");
}

// --- ss -----------------------------------------------------------------------------------------

fn ss_line(local: &str) -> String {
    format!("LISTEN 0      128   {local} 0.0.0.0:*\n")
}

#[test]
fn ss_addresses() {
    let both = Listening::NonLocal { v4: true, v6: true };
    let v4 = Listening::NonLocal {
        v4: true,
        v6: false,
    };
    let v6 = Listening::NonLocal {
        v4: false,
        v6: true,
    };
    for (local, want) in [
        ("0.0.0.0:22", v4),
        ("10.1.2.3:22", v4),
        ("127.0.0.1:22", Listening::LocalOnly),
        ("127.0.0.53%lo:22", Listening::LocalOnly),
        ("*:22", both),
        ("[::]:22", both),
        ("[::1]:22", Listening::LocalOnly),
        ("[::ffff:127.0.0.1]:22", Listening::LocalOnly),
        ("[::ffff:10.0.0.1]:22", both),
        ("[FE80::1]:22", v6),
        ("[fe80::1]%eth0:22", v6),
        ("[fe80::1%eth0]:22", v6),
        ("0.0.0.0:0022", v4),
        (&format!("0.0.0.0:{}22", "0".repeat(28)), v4),
        ("0.0.0.0:65558", Listening::NotListening),
        ("0.0.0.0:99999999999999999999999", Listening::NotListening),
        ("0.0.0.0:2222", Listening::NotListening),
    ] {
        assert_eq!(listening(&ss_line(local), 22), Ok(want), "{local}");
    }
    assert_eq!(
        listening("", 22),
        Err(ParseError(
            "ss printed a local address of an unexpected form"
        ))
    );
    assert_eq!(
        listening("\n\n", 22),
        Err(ParseError(
            "ss printed a local address of an unexpected form"
        ))
    );
    let mixed = format!("{}{}", ss_line("127.0.0.1:22"), ss_line("[::]:22"));
    assert_eq!(listening(&mixed, 22), Ok(both));
    let other = format!("{}{}", ss_line("x:443"), ss_line("127.0.0.1:22"));
    assert_eq!(listening(&other, 22), Ok(Listening::LocalOnly));
}

#[test]
fn ss_refuses() {
    let form = Err(ParseError(
        "ss printed a local address of an unexpected form",
    ));
    for text in [
        "LISTEN 0 128 0.0.0.0:22\n".to_string(),
        ss_line("22"),
        ss_line(":22"),
        ss_line("0.0.0.0:2x"),
        ss_line("0.0.0.0:"),
        ss_line("host:22"),
        ss_line("1.2.3:22"),
        ss_line("[::1:22"),
        ss_line("[]:22"),
        ss_line("[g::1]:22"),
        ss_line("[1.2.3.4]:22"),
        // A bad port field refuses the whole output, also after a line of the port. An address of
        // the wrong form on another port is not read, as in the shell.
        format!(
            "{}LISTEN 0 128 0.0.0.0:http 0.0.0.0:*\n",
            ss_line("0.0.0.0:22")
        ),
    ] {
        assert_eq!(listening(&text, 22), form, "{text:?}");
    }
}

const SOCKET_FORM: ParseError = ParseError("ss printed a socket of an unexpected form");

/// The families that a socket serves, IPv4 and IPv6.
type Serves = (bool, bool);
const V4: Serves = (true, false);
const V6: Serves = (false, true);
const BOTH: Serves = (true, true);

fn socket(
    protocol: &'static str,
    port: u16,
    local: bool,
    (v4, v6): Serves,
    pids: &[u32],
) -> Socket {
    Socket {
        protocol,
        port,
        local,
        v4,
        v6,
        pids: pids.to_vec(),
    }
}

#[test]
fn fixtures_sockets() {
    let read = |name| {
        let mut s = sockets(&fixture("ss", name)).unwrap();
        s.sort_by_key(|s| (s.protocol, s.port, s.local, s.v6));
        s.dedup();
        s
    };
    assert_eq!(
        read("debian-clean.ss-Hlntup"),
        [
            socket("tcp", 22, false, V4, &[771]),
            socket("tcp", 22, false, BOTH, &[771]),
            socket("tcp", 53, true, V4, &[365]),
            socket("tcp", 5355, false, V4, &[365]),
            socket("tcp", 5355, false, BOTH, &[365]),
            socket("udp", 53, true, V4, &[365]),
            socket("udp", 68, false, V4, &[649]),
            socket("udp", 5355, false, V4, &[365]),
            socket("udp", 5355, false, BOTH, &[365]),
        ]
    );
    assert_eq!(
        read("ubuntu-clean.ss-Hlntup"),
        [
            socket("tcp", 22, false, V4, &[1, 995]),
            socket("tcp", 22, false, BOTH, &[1, 995]),
            socket("tcp", 53, true, V4, &[494]),
            socket("udp", 53, true, V4, &[494]),
            socket("udp", 68, false, V4, &[666]),
        ]
    );
}

#[test]
fn sockets_owners() {
    let one = |users: &str| {
        let text = format!(
            "tcp   LISTEN 0      128   0.0.0.0:22 0.0.0.0:* {users}\nudp UNCONN 0 0 [::1]:53 [::]:*\n"
        );
        let s = sockets(&text).unwrap_or_else(|e| panic!("{users:?}: {e}"));
        assert_eq!(s.len(), 2, "{users:?}");
        assert_eq!(s[1], socket("udp", 53, true, V6, &[]), "{users:?}");
        assert!(!s[0].local);
        s[0].pids.clone()
    };
    for (users, want) in [
        ("users:((\"sshd\",pid=7,fd=3))", &[7][..]),
        ("users:((\"sshd\",pid=7,fd=3))  ", &[7]),
        ("users:((\"a b\",pid=7,fd=3))", &[7]),
        ("users:((\"a),(b\",pid=7,fd=3))", &[7]),
        (
            "users:((\"b\",pid=9,fd=3),(\"a\",pid=7,fd=3),(\"a\",pid=7,fd=4))",
            &[7, 9],
        ),
        ("", &[]),
        // The process name `",pid=1,fd=3`, as `ss` prints it.
        ("users:((\"\",pid=1,fd=3\",pid=560,fd=3))", &[]),
        ("users:((\"a\",pid=1,fd=3),\",pid=560,fd=3))", &[]),
        ("users:((\"a\"b\",pid=7,fd=3))", &[]),
        ("users:((\"a\",pid=7,fd=3)", &[]),
        ("users:((\"a\",pid=7", &[]),
        ("users:((\"a\",pid=,fd=3))", &[]),
        ("users:((\"a\",pid=99999999999,fd=3))", &[]),
        ("users:((\"a\",pid=7,fd=3)) x", &[]),
        ("ino:5", &[]),
        // A line feed in a name. The rest of the name looks like the start of a line of `ss`.
        ("users:((\"x\ny\",pid=7,fd=3))", &[]),
        ("users:((\"\ntcp LISTEN\",pid=7,fd=3))", &[]),
        ("users:((\"\ntcp LISTEN 0 0\",pid=7,fd=3))", &[]),
        ("users:((\"\n\n\",pid=7,fd=3))", &[]),
    ] {
        assert_eq!(one(users), want, "{users:?}");
    }
}

#[test]
fn sockets_addresses() {
    for (local, port, want, serves) in [
        ("0.0.0.0:22", 22, false, V4),
        ("10.0.2.15%eth0:68", 68, false, V4),
        ("127.0.0.53%lo:53", 53, true, V4),
        ("*:80", 80, false, BOTH),
        ("[::]:80", 80, false, BOTH),
        ("[::1]:80", 80, true, V6),
        ("[::ffff:127.0.0.1]:80", 80, true, BOTH),
        ("[::ffff:10.0.0.1]:80", 80, false, BOTH),
        ("[2001:db8::1]:80", 80, false, V6),
        ("[fe80::1]%eth0:546", 546, false, V6),
        ("[fe80::1%eth0]:546", 546, false, V6),
        ("0.0.0.0:65535", 65_535, false, V4),
    ] {
        let text = format!("tcp LISTEN 0 128 {local} *:*\n");
        assert_eq!(
            sockets(&text),
            Ok(vec![socket("tcp", port, want, serves, &[])]),
            "{local}"
        );
    }
    assert_eq!(sockets(""), Ok(Vec::new()));
    assert_eq!(sockets("\n"), Ok(Vec::new()));
}

#[test]
fn sockets_refuses() {
    for text in [
        "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
        "tcp ESTAB 0 128 0.0.0.0:22 0.0.0.0:*\n",
        "udp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
        "tcp LISTEN 0 x 0.0.0.0:22 0.0.0.0:*\n",
        "tcp LISTEN 0 128\n",
        // Cut off after the local address.
        "tcp LISTEN 0 128 0.0.0.0:22\n",
        "tcp LISTEN 0 128 0.0.0.0:0 0.0.0.0:*\n",
        "tcp LISTEN 0 128 0.0.0.0:65536 0.0.0.0:*\n",
    ] {
        assert_eq!(sockets(text), Err(SOCKET_FORM), "{text:?}");
    }
    for local in ["0.0.0.0:http", "0.0.0.0", "host:22", "[::1:22", ":22"] {
        assert_eq!(
            sockets(&format!("tcp LISTEN 0 128 {local} 0.0.0.0:*\n")),
            Err(ParseError(
                "ss printed a local address of an unexpected form"
            )),
            "{local}"
        );
    }
}

// --- cgroup -------------------------------------------------------------------------------------

#[test]
fn cgroup_units() {
    let long = format!("0::/{}.service\n", "a".repeat(248));
    for (text, want) in [
        ("0::/system.slice/ssh.service\n", Some("ssh.service")),
        ("0::/init.scope\n", Some("init.scope")),
        (
            "0::/system.slice/system-getty.slice/getty@tty1.service",
            Some("getty@tty1.service"),
        ),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n",
            Some("user@1000.service"),
        ),
        (
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            Some("session-3.scope"),
        ),
        // A service that names an inner folder after another service.
        (
            "0::/system.slice/evil.service/ssh.service\n",
            Some("evil.service"),
        ),
        (
            "1:name=systemd:/system.slice/a.service\n0::/system.slice/b.service\n",
            Some("b.service"),
        ),
        ("0::/a\\x2db.service\n", Some("a\\x2db.service")),
        // A bad outer name is not passed over for an inner one.
        ("0::/a b.service/ssh.service\n", None),
        ("0::/.service\n", None),
        ("0::/\n", None),
        ("0::/user.slice\n", None),
        ("0::/docker/ssh.service.d\n", None),
        ("12:pids:/system.slice/ssh.service\n", None),
        ("", None),
        (long.as_str(), None),
    ] {
        assert_eq!(unit(text), want, "{text:?}");
    }
}

// --- nft ----------------------------------------------------------------------------------------

/// A ruleset of one inet table with a drop-policy input chain that holds the rules.
fn input(rules: &str) -> String {
    format!(
        "table inet filter {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n{rules}\n\t}}\n}}\n"
    )
}

fn fw(ruleset: &str, port: u16) -> Result<Firewall, ParseError> {
    firewall(ruleset, port, true, true)
}

#[test]
fn nft_verdicts() {
    use Firewall::{Allowed, Blocked};
    for (rules, port, want) in [
        ("", 22, Blocked),
        ("tcp dport 22 accept", 22, Allowed),
        ("tcp dport 22 accept", 8080, Blocked),
        ("tcp dport == 22 accept", 22, Allowed),
        ("tcp dport { 22, 80 } accept", 80, Allowed),
        ("tcp dport { 22, 80 } accept", 81, Blocked),
        ("tcp dport 22,80 accept", 80, Allowed),
        ("tcp dport 1000-2000 accept", 1500, Allowed),
        ("tcp dport 1000-2000 accept", 999, Blocked),
        ("tcp dport ssh accept", 8080, Allowed),
        ("tcp dport != 22 accept", 22, Allowed),
        ("tcp dport @ports accept", 22, Allowed),
        ("iif \"lo\" accept", 22, Blocked),
        ("iifname \"lo\" accept", 22, Blocked),
        ("iifname { \"lo\" } accept", 22, Blocked),
        ("iifname \"eth0\" accept", 22, Allowed),
        ("iifname \"eth 0\" accept", 22, Allowed),
        ("ct state established,related accept", 22, Blocked),
        ("ct state { established, related } accept", 22, Blocked),
        ("ct state new accept", 22, Allowed),
        (
            "ct state vmap { invalid : drop, established : accept, related : accept }",
            22,
            Blocked,
        ),
        (
            "ct state vmap { established : accept, new : accept }",
            22,
            Allowed,
        ),
        ("ct state vmap { established : jump x }", 22, Allowed),
        ("ct state vmap @m", 22, Allowed),
        ("tcp dport vmap { 22 : accept }", 8080, Allowed),
        ("meta l4proto udp accept", 22, Blocked),
        ("meta l4proto { udp, icmp } accept", 22, Blocked),
        ("meta l4proto tcp accept", 22, Allowed),
        ("meta l4proto 6 accept", 22, Allowed),
        ("meta l4proto 17 accept", 22, Blocked),
        ("meta l4proto 1-10 accept", 22, Allowed),
        ("meta l4proto 7-10 accept", 22, Blocked),
        ("udp dport 53 accept", 53, Blocked),
        ("icmp type echo-request accept", 22, Blocked),
        ("sctp dport 22 accept", 22, Blocked),
        ("ip saddr 10.0.0.0/8 ip6 saddr ::1 accept", 22, Blocked),
        ("tcp dport 22 counter accept comment \"a { b\"", 22, Allowed),
        ("tcp dport 22 drop", 22, Blocked),
        ("tcp dport 22 jump missing", 22, Allowed),
        ("tcp dport {\n22,\n80\n} accept", 80, Allowed),
        ("tcp dport {\n22,\n80\n} accept", 81, Blocked),
    ] {
        assert_eq!(fw(&input(rules), port), Ok(want), "{rules:?} port {port}");
    }
}

#[test]
fn nft_source_and_families() {
    use Firewall::{Allowed, Blocked, Restricted};
    let r =
        input("ip saddr 10.0.0.0/8 tcp dport 22 accept\nip6 saddr fd00::/8 tcp dport 22 accept");
    assert_eq!(fw(&r, 22), Ok(Restricted));
    let r = input("ip saddr 0.0.0.0/0 accept");
    assert_eq!(firewall(&r, 22, true, false), Ok(Allowed));
    // The ip saddr rule is IPv4 only: IPv6 is blocked, IPv4 restricted, so the result is restricted.
    let r = input("ip saddr 10.0.0.0/8 accept");
    assert_eq!(firewall(&r, 22, true, false), Ok(Restricted));
    assert_eq!(firewall(&r, 22, false, true), Ok(Blocked));
    assert_eq!(fw(&r, 22), Ok(Restricted));
    // An ip6 nexthdr match limits the rule to IPv6.
    let r = input("ip6 nexthdr udp accept\nip protocol tcp accept");
    assert_eq!(firewall(&r, 22, false, true), Ok(Blocked));
    assert_eq!(firewall(&r, 22, true, false), Ok(Allowed));
    assert_eq!(fw(&r, 22), Ok(Allowed));
    // A table of family ip filters IPv4 only.
    let r = "table ip filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
    assert_eq!(firewall(r, 22, true, false), Ok(Blocked));
    assert_eq!(firewall(r, 22, false, true), Ok(Allowed));
    assert_eq!(fw(r, 22), Ok(Allowed));
    assert_eq!(
        firewall(r, 22, false, false),
        Err(ParseError("nft printed a ruleset of an unexpected form"))
    );
}

#[test]
fn nft_chains() {
    use Firewall::{Allowed, Blocked, Restricted};
    let jump = |verb: &str, from: &str, rules: &str| {
        format!(
            "table inet filter {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n\t\t{from} {verb} allow\n\t}}\n\n\tchain allow {{\n{rules}\n\t}}\n}}\n"
        )
    };
    assert_eq!(
        fw(
            &jump(
                "jump",
                "tcp dport 22",
                "ip saddr 192.168.1.0/24 accept\nip6 saddr fd00::/8 accept"
            ),
            22
        ),
        Ok(Restricted)
    );
    assert_eq!(fw(&jump("goto", "tcp dport 22", "accept"), 22), Ok(Allowed));
    assert_eq!(fw(&jump("jump", "tcp dport 22", "accept"), 80), Ok(Blocked));
    // The source match of the jump path carries into the chain.
    assert_eq!(
        firewall(
            &jump("jump", "ip saddr 10.0.0.0/8", "accept"),
            22,
            true,
            false
        ),
        Ok(Restricted)
    );
    assert_eq!(
        fw(&jump("jump", "iifname \"lo\"", "accept"), 22),
        Ok(Blocked)
    );
    // A chain that jumps to itself is cut at depth 16 and counts as an open accept.
    let looped = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tjump a\n\t}\n\tchain a {\n\t\tjump a\n\t}\n}\n";
    assert_eq!(fw(looped, 22), Ok(Allowed));
    // A jump target in another table does not count as found.
    let other = "table inet a {\n\tchain allow {\n\t\taccept\n\t}\n}\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tjump allow\n\t}\n}\n";
    assert_eq!(fw(other, 22), Ok(Allowed));
    // A dormant table filters nothing.
    let dormant = "table inet filter {\n\tflags dormant\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
    assert_eq!(fw(dormant, 22), Ok(Allowed));
    // Only base chains with hook input and policy drop count.
    let accept_policy = input("").replace("policy drop;", "policy accept;");
    assert_eq!(fw(&accept_policy, 22), Ok(Allowed));
    let forward = input("").replace("hook input", "hook forward");
    assert_eq!(fw(&forward, 22), Ok(Allowed));
    // Two input chains: one blocked chain blocks the family.
    let two = format!(
        "{}{}",
        input("accept"),
        input("").replace("table inet filter", "table inet other")
    );
    assert_eq!(fw(&two, 22), Ok(Blocked));
    // Sets, comments and devices lines are skipped.
    let set = "table inet filter {\n\tset ok {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.1 }\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tcomment \"in { put\"\n\t\ttcp dport 22 accept\n\t}\n}\n";
    assert_eq!(fw(set, 22), Ok(Allowed));
    assert_eq!(fw(set, 23), Ok(Blocked));
    assert_eq!(fw("", 22), Ok(Allowed));
    assert_eq!(fw("# a comment\n\n", 22), Ok(Allowed));
}

#[test]
fn nft_refuses() {
    let form = Err(ParseError("nft printed a ruleset of an unexpected form"));
    for text in [
        "tcp dport 22 accept\n".to_string(),
        "table inet filter\n".to_string(),
        "}\n".to_string(),
        "table inet filter {\n".to_string(),
        "table inet filter {\n\tchain input\n}\n".to_string(),
        "table inet filter {\n\tchain input x {\n\t}\n}\n".to_string(),
        "table inet filter {\n\tset s {\n}\n".to_string(),
        "table inet filter {\n\tx }\n}\n".to_string(),
        input("tcp dport { 22 accept"),
        input("tcp dport 22 } accept"),
        "table \"a b\" filter {\n}\n".to_string(),
        "table inet filter { x\n}\n".to_string(),
        "table inet filter x { # progname a\n}\n".to_string(),
    ] {
        assert_eq!(fw(&text, 22), form, "{text:?}");
    }
}

/// nftables 1.1.3 writes the program that owns a table after the brace of its line.
#[test]
fn nft_reads_the_comment_of_a_table_line() {
    let ruleset = fixture("nft", "debian-firewalld.nft");
    assert!(ruleset.starts_with("table inet firewalld { # progname firewalld\n"));
    assert_eq!(fw(&ruleset, 22), Ok(Firewall::Allowed));
    let text = input("").replace("filter {\n\tchain", "filter { # { x\n\tchain");
    assert_eq!(fw(&text, 22), Ok(Firewall::Blocked));
}

// --- nft_input ----------------------------------------------------------------------------------

fn tables(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// The value of `firewall_input`, which must have its form.
fn fi(ruleset: &str) -> String {
    let value = firewall_input(ruleset).unwrap_or_else(|e| panic!("{e}: {ruleset}"));
    assert!(ValueForm::FirewallInput.check(&value), "{value:?}");
    value
}

/// One field of the value of `firewall_input`, from 1.
fn field(ruleset: &str, number: usize) -> String {
    fi(ruleset).split(' ').nth(number - 1).unwrap().to_string()
}

/// The ports of the list that the ruleset names, for a protocol and one of the two families.
fn ruled(ruleset: &str, protocol: &'static str, ports: &[u16]) -> Vec<u16> {
    let r = RuledPorts::read(ruleset).unwrap();
    ports
        .iter()
        .copied()
        .filter(|p| [V4, V6].map(|f| r.has(&socket(protocol, *p, false, f, &[]))) != [false; 2])
        .collect()
}

#[test]
fn fixtures_firewall_input() {
    let ports = [
        21, 22, 25, 26, 53, 68, 80, 443, 5353, 5432, 8005, 8011, 9005,
    ];
    let cases: [(&str, &str, &[u16], &[u16]); 20] = [
        ("debian-clean", "none accept no no", &[], &[]),
        ("debian-planted", "none accept no no", &[], &[]),
        ("ubuntu-clean", "none accept no no", &[], &[]),
        ("ubuntu-planted", "none accept no no", &[], &[]),
        (
            "ufw-allow",
            "ufw drop no no",
            &[22, 80, 443, 5432],
            &[22, 68, 5353],
        ),
        // 80 and 443 are open before the rule that drops loopback sources.
        (
            "ufw-limit",
            "ufw drop no yes",
            &[22, 80, 443, 5432],
            &[68, 5353],
        ),
        // nftables 1.0.2 prints the match `recent` as a comment.
        (
            "ufw-allow-ubuntu-22.04",
            "ufw drop no no",
            &[22],
            &[68, 5353],
        ),
        (
            "ufw-limit-ubuntu-22.04",
            "ufw drop no yes",
            &[22],
            &[68, 5353],
        ),
        ("ufw-guard", "ufw drop yes yes", &[22, 80, 443], &[68, 5353]),
        ("ufw-ipv6-no", "ufw drop no yes", &[22], &[68, 5353]),
        ("ufw-limit-interface", "ufw drop no no", &[22], &[68, 5353]),
        ("ufw-limit-source", "ufw drop no no", &[22], &[68, 5353]),
        ("ufw-deny-narrow", "ufw drop no no", &[22], &[68, 5353]),
        (
            "ufw-allow-interface",
            "ufw accept no no",
            &[22],
            &[68, 5353],
        ),
        ("ufw-disabled", "none accept no no", &[], &[]),
        ("debian-firewalld", "firewalld accept no no", &[22], &[]),
        ("ubuntu-firewalld", "firewalld accept no no", &[22], &[]),
        // The table of firewall_restrict_port accepts every port but one from everywhere.
        ("restrict-port", "nftables accept no no", &[22], &[]),
        ("restrict-port-flushed", "nftables drop yes no", &[], &[]),
        (
            "native",
            "nftables drop yes no",
            &[22, 25, 443, 5353, 8005, 9005],
            &[53, 68, 5353],
        ),
    ];
    let mut names: Vec<String> = cases.iter().map(|c| format!("{}.nft", c.0)).collect();
    names.sort();
    assert_eq!(names, fixture_names("nft", ""));
    for (name, want, tcp, udp) in cases {
        let ruleset = fixture("nft", &format!("{name}.nft"));
        assert_eq!(fi(&ruleset), want, "{name}");
        assert_eq!(ruled(&ruleset, "tcp", &ports), tcp, "{name}: tcp");
        assert_eq!(ruled(&ruleset, "udp", &ports), udp, "{name}: udp");
    }
}

/// The chain of the user's rules, with one line moved to its start.
fn moved_first(ruleset: &str, chain: &str, line: &str) -> String {
    let start = format!("\tchain {chain} {{\n");
    let rule = format!("\t\t{line}\n");
    assert!(ruleset.contains(&start) && ruleset.contains(&rule));
    ruleset
        .replace(&rule, "")
        .replace(&start, &format!("{start}{rule}"))
}

#[test]
fn firewall_input_of_ufw() {
    let no_v6 = fixture("nft", "ufw-ipv6-no.nft");
    let deny = "ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop";
    let first = moved_first(&no_v6, "ufw-user-input", deny);
    assert_eq!(fi(&first), "ufw drop yes yes");

    // An accept before the limit rule. One for a source is an exemption, one for another port or
    // for established connections does not matter.
    let guard = fixture("nft", "ufw-guard.nft");
    let start = "\tchain ufw-user-input {\n";
    for (rule, want) in [
        ("tcp dport 22 accept", "no"),
        ("tcp dport { 20-30 } accept", "no"),
        ("iifname \"eth0\" accept", "no"),
        ("ct state new accept", "no"),
        ("ip saddr 0.0.0.0/0 tcp dport 22 accept", "no"),
        ("ip saddr 10.0.0.0/8 tcp dport 22 accept", "yes"),
        ("tcp dport 23 accept", "yes"),
        ("udp dport 22 accept", "yes"),
        ("ct state established accept", "yes"),
        // It can take the packet past the limit rule.
        ("tcp dport 22 return", "no"),
        ("tcp dport 23 return", "yes"),
    ] {
        let text = guard.replace(start, &format!("{start}\t\t{rule}\n"));
        assert_eq!(field(&text, 4), want, "{rule}");
    }
    // An accept after the limit rule does not matter. A second rule of the same family does.
    let limit = "tcp dport 22 ct state new xt match \"recent\" counter packets 0 bytes 0 jump ufw-user-limit\n";
    for (extra, want) in [
        ("ip saddr 10.0.0.0/8 ", "no"),
        ("ip daddr 10.0.0.1 ", "no"),
        ("iifname \"eth1\" ", "no"),
        ("limit rate 1/second ", "no"),
        ("meta l4proto tcp ", "yes"),
    ] {
        let text = guard.replace(limit, &format!("{extra}{limit}"));
        assert_ne!(text, guard);
        assert_eq!(field(&text, 4), want, "{extra}");
    }
    // One family without a limit rule, and SSH let in there.
    let v6_only = guard.replace(limit, "");
    assert_eq!(field(&v6_only, 4), "no");

    // ufw beside another manager.
    let with_table = format!("{guard}{}", fixture("nft", "restrict-port.nft"));
    assert_eq!(field(&with_table, 1), "mixed");
    let with_drop = format!(
        "{guard}table inet f2b {{\n\tchain input {{\n\t\ttype filter hook input priority filter - 1; policy accept;\n\t\ttcp dport 22 ip saddr @banned reject with icmp port-unreachable\n\t\tip saddr 10.9.9.9 drop\n\t}}\n}}\n"
    );
    assert_eq!(fi(&with_drop), "ufw drop yes yes");
}

/// The comment that nftables 1.0.2 prints for the match `recent`.
#[test]
fn firewall_input_of_a_recent_comment() {
    let guard = fixture("nft", "ufw-guard.nft");
    let printed = "xt match \"recent\" counter packets 0 bytes 0 jump ufw-user-limit\n";
    assert!(guard.contains(printed));
    let with = |text: &str| guard.replace(printed, &format!("{text} jump ufw-user-limit\n"));
    for (text, want) in [
        (
            "# recent: UPDATE seconds: 30 hit_count: 6 name: DEFAULT side: source mask: 255.255.255.255 counter packets 0 bytes 0",
            "yes",
        ),
        // Parameters of another form are a match that is not known.
        (
            "# recent: UPDATE seconds: 30 name: DEFAULT counter packets 0 bytes 0",
            "no",
        ),
        (
            "# recent: UPDATE burst: 3 name: DEFAULT side: source counter packets 0 bytes 0",
            "no",
        ),
        (
            "# recent: UPDATE name: DEFAULT side: both counter packets 0 bytes 0",
            "no",
        ),
        (
            "# ! recent: UPDATE name: DEFAULT side: source counter packets 0 bytes 0",
            "no",
        ),
        // Any other comment is a match that is not known.
        ("# #conn src/32 > 3 counter packets 0 bytes 0", "no"),
        ("# recent counter packets 0 bytes 0", "no"),
    ] {
        assert_eq!(field(&with(text), 4), want, "{text}");
    }
    // The name of the list is no verdict.
    let named = "# recent: SET name: accept side: source counter packets 0 bytes 0";
    let tcp = "tcp dport 22 ct state new";
    assert_eq!(
        fi(&input(&format!("{tcp} {named}"))),
        "nftables drop yes no"
    );
    assert_eq!(ruled(&input(&format!("{tcp} {named}")), "tcp", &[22]), []);
    assert_eq!(
        ruled(&input(&format!("{tcp} {named} accept")), "tcp", &[22]),
        [22]
    );
    // The match does not make an accept narrow. A rule with no match before the comment starts
    // with it, and still counts.
    for rule in [
        format!("{named} accept"),
        "# #conn src/32 <= 5 counter packets 0 bytes 0 accept".to_string(),
    ] {
        assert_eq!(field(&open_chain(&rule), 2), "accept", "{rule}");
        assert_eq!(fw(&input(&rule), 22), Ok(Firewall::Allowed), "{rule}");
    }
}

/// Other matches can follow the parameters of `recent`. Each form reads as `xt match "recent"`.
#[test]
fn firewall_input_of_matches_after_a_recent_comment() {
    let xt = "xt match \"recent\"";
    let forms = [
        "# recent: SET name: DEFAULT side: source mask: 255.255.255.255",
        "# recent: CHECK name: counter side: source mask: 255.255.255.255",
        "# recent: REMOVE name: accept side: dest mask: 255.255.255.255",
        "# recent: UPDATE seconds: 5 reap hit_count: 3 TTL-Match name: DEFAULT side: source mask: 255.255.255.0",
        "# recent: CHECK name: side: side: source mask: 255.255.255.255",
        "# recent: CHECK name: a drop side: source mask: ffff::",
        "# recent: SET name: DEFAULT side: source",
        "# recent: SET name: DEFAULT side: source # recent: UPDATE seconds: 3 name: DEFAULT side: source",
    ];
    for form in forms {
        for (rule, want) in [
            (
                "meta l4proto tcp R tcp dport 8443 counter packets 0 bytes 0 accept",
                "nftables drop no no",
            ),
            (
                "R ct state established counter packets 0 bytes 0 accept",
                "nftables drop yes no",
            ),
            (
                "R ip saddr 10.0.0.1-10.0.0.9 counter packets 0 bytes 0 accept",
                "nftables drop yes no",
            ),
            (
                "R counter packets 0 bytes 0 accept",
                "nftables accept no no",
            ),
        ] {
            let [old, new] = [form, xt].map(|m| input(&rule.replace('R', m)));
            assert_eq!(fi(&old), want, "{form}: {rule}");
            assert_eq!(fi(&new), want, "{rule}");
            assert_eq!(
                ruled(&old, "tcp", &[22, 8443]),
                ruled(&new, "tcp", &[22, 8443]),
                "{form}: {rule}"
            );
        }
        let ports = input(&format!("meta l4proto tcp {form} tcp dport 8443 accept"));
        assert_eq!(ruled(&ports, "tcp", &[22, 8443]), [8443], "{form}");

        // A limit rule for some sources only does not limit SSH.
        let guard = fixture("nft", "ufw-guard.nft");
        let limit = "xt match \"recent\" counter packets 0 bytes 0 jump ufw-user-limit\n";
        for (extra, want) in [("", "yes"), ("ip saddr 10.0.0.1-10.0.0.9 ", "no")] {
            let text = guard.replace(
                limit,
                &format!("{form} {extra}counter packets 0 bytes 0 jump ufw-user-limit\n"),
            );
            assert_ne!(text, guard);
            assert_eq!(field(&text, 4), want, "{form} {extra}");
        }
    }
    // The name of the list of a negated match is no verdict, so the accept still counts.
    let negated = "# ! recent: CHECK name: reject side: source mask: 255.255.255.255 counter packets 0 bytes 0 accept";
    assert_eq!(field(&input(negated), 2), "accept");
}

/// The words of a comment match are no part of the rule. nftables 1.0.2 printed each of these lines
/// for a rule of iptables 1.8.7, whose verdict is the word at the end.
#[test]
fn the_words_of_a_comment_match_are_not_read() {
    let counter = "counter packets 0 bytes 0";
    let mask = "side: source mask: 255.255.255.255";
    let mut comments = vec![
        "# STRING match  \"x reject y\" ALGO name bm TO 65535".to_string(),
        "# PHYSDEV match --physdev-in reject".to_string(),
        "# OS fingerprint match reject".to_string(),
        "# u32 \"0x0=0x1\"".to_string(),
        "# socket --transparent".to_string(),
        "# tos match0x10/0xff".to_string(),
        "# #conn src/32 <= 5".to_string(),
        "# match-set ports src,dst".to_string(),
        "# match-set reject src return-nomatch packets-gt 5".to_string(),
        format!("# match-set reject src # recent: SET name: accept {mask}"),
        // Names with a blank, a brace, a counter or the text of a comment.
        "# match-set a { src".to_string(),
        "# match-set } src".to_string(),
        "# match-set counter packets 0 bytes 0 x src".to_string(),
        "# match-set x src # reject src".to_string(),
        format!("# recent: CHECK name: {{ {mask}"),
    ];
    for name in [
        "accept",
        "jump",
        "goto",
        "reject",
        "drop",
        "counter",
        "queue",
        "a reject",
        "x src reject",
    ] {
        for not in ["", "! "] {
            comments.push(format!("# {not}match-set {name} src"));
            comments.push(format!("# {not}recent: CHECK name: {name} {mask}"));
        }
    }
    for comment in &comments {
        // The verdict after the comment counts.
        for (verdict, state, policy, ports) in [
            ("accept", Firewall::Allowed, "accept", vec![]),
            ("jump missing", Firewall::Allowed, "accept", vec![]),
            ("drop", Firewall::Blocked, "drop", vec![]),
            ("reject", Firewall::Blocked, "drop", vec![]),
            ("", Firewall::Blocked, "drop", vec![]),
        ] {
            let text = input(&format!("{comment} {counter} {verdict}"));
            assert_eq!(fw(&text, 22), Ok(state), "{comment} {verdict}");
            assert_eq!(field(&text, 2), policy, "{comment} {verdict}");
            assert_eq!(ruled(&text, "tcp", &[22]), ports, "{comment} {verdict}");
        }
        // The matches before it count, and so do the rules after it.
        let text = input(&format!(
            "meta l4proto tcp tcp dport 22 {comment} {counter} accept\ntcp dport 80 accept"
        ));
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(fw(&text, 81), Ok(Firewall::Blocked), "{comment}");
        assert_eq!(field(&text, 2), "drop", "{comment}");
        assert_eq!(ruled(&text, "tcp", &[22, 80, 81]), [22, 80], "{comment}");
        // The output without the values of the counters.
        let text = input(&format!("{comment} counter accept"));
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(field(&text, 2), "accept", "{comment}");
    }
    // A target that is printed as a comment has no verdict.
    for target in [
        "# add-set accept src",
        "# add-set jump src",
        "# timeout:5 label:accept",
        "# name accept interval 250.0ms ewmalog 500.0ms",
    ] {
        let text = input(&format!("tcp dport 22 {counter} {target}"));
        assert_eq!(fw(&text, 22), Ok(Firewall::Blocked), "{target}");
        assert_eq!(field(&text, 2), "drop", "{target}");
        assert_eq!(ruled(&text, "tcp", &[22]), [], "{target}");
    }
}

/// The matches after a comment match count only when its end is clear.
#[test]
fn matches_after_a_comment_match() {
    let after = "tcp dport 22 counter packets 0 bytes 0 accept";
    let mask = "side: source mask: 255.255.255.255";
    for comment in [
        "# match-set jump src".to_string(),
        "# ! match-set reject src,dst".to_string(),
        "# #conn src/32 > 5".to_string(),
        "# match-set accept src # match-set reject dst".to_string(),
        format!("# match-set accept src # recent: SET name: drop {mask}"),
        format!("# recent: SET name: a reject {mask}"),
    ] {
        let text = input(&format!("meta l4proto tcp {comment} {after}"));
        assert_eq!(field(&text, 2), "drop", "{comment}");
        assert_eq!(ruled(&text, "tcp", &[22, 80]), [22], "{comment}");
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Blocked), "{comment}");
    }
    // The port can be a part of the name, so the accept is for every port.
    for comment in [
        "# match-set a tcp dport 22 src".to_string(),
        "# match-set a src tcp dport 22 dst".to_string(),
        "# match-set a src th dport 22 # b src".to_string(),
        "# PHYSDEV match --physdev-in x tcp dport 22".to_string(),
        format!("# recent: SET name: a side: source tcp dport 22 {mask}"),
        format!("# recent: SET name: a side: source tcp dport 22 # b {mask}"),
    ] {
        let text = input(&format!("{comment} counter packets 0 bytes 0 accept"));
        assert_eq!(field(&text, 2), "accept", "{comment}");
        assert_eq!(ruled(&text, "tcp", &[22]), [], "{comment}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Allowed), "{comment}");
    }
}

#[test]
fn firewall_input_narrowing_matches() {
    // Each kind of the closed list keeps the policy `drop`.
    for rule in [
        "iif \"lo\" accept",
        "iifname \"lo\" accept",
        "iifname { \"lo\" } accept",
        "ip saddr 10.0.0.0/8 accept",
        "ip6 saddr fe80::/10 accept",
        "ip saddr @office accept",
        "ip daddr 224.0.0.251 accept",
        "ip daddr 255.255.255.255 accept",
        "ip6 daddr ff02::fb accept",
        "fib daddr type multicast accept",
        "fib daddr type { broadcast, multicast } accept",
        "tcp dport 22 accept",
        "tcp dport { 22, 80-90 } accept",
        "tcp dport 0-32767 accept",
        "tcp dport @tcp_ports accept",
        "tcp dport vmap { 22 : accept, 23 : drop }",
        "ip protocol icmp accept",
        "meta l4proto { icmp, 58 } accept",
        "icmp type echo-request accept",
        "ct state established,related accept",
        "ct state vmap { established : accept, invalid : drop }",
        "tcp dport 22 counter packets 1 bytes 2 log prefix \"a, { accept\" level warn accept",
        "tcp dport 22 goto open",
    ] {
        let text = open_chain(rule);
        assert_eq!(field(&text, 2), "drop", "{rule}");
    }
    // No other match narrows an accept.
    for rule in [
        "accept",
        "counter packets 0 bytes 0 accept",
        "ct state new accept",
        "ct state established,new accept",
        "ct state untracked accept",
        "ct state != invalid accept",
        "iifname \"eth0\" accept",
        "iifname \"wg0\" accept",
        "iifname { \"lo\", \"eth0\" } accept",
        "iifname != \"lo\" accept",
        "udp sport 53 accept",
        "tcp sport 1024-65535 accept",
        "limit rate 10/second accept",
        "xt match \"recent\" accept",
        "ip daddr 10.0.0.1 accept",
        "ip daddr 224.0.0.0/3 accept",
        "fib daddr type local accept",
        "ip saddr 0.0.0.0/0 accept",
        "ip saddr { 0.0.0.0/1, 128.0.0.0/1 } accept",
        "ip saddr != 10.0.0.1 accept",
        "ip saddr & 255.0.0.0 == 10.0.0.0 accept",
        "tcp dport != 22 accept",
        "tcp dport > 1024 accept",
        "tcp dport 0-32768 accept",
        "tcp dport { 0-21, 23-65535 } accept",
        "tcp dport @absent accept",
        "tcp dport 9-1 accept",
        "meta l4proto tcp accept",
        "meta l4proto { tcp, udp } accept",
        "meta l4proto != tcp accept",
        "meta mark 0x1 accept",
        "ip saddr . tcp dport { 10.0.0.1 . 22 } accept",
        "ct state vmap { new : accept }",
        "ct state vmap @states",
        "queue to 1",
        "jump open",
        "goto open",
        "jump absent",
        "jump loop",
    ] {
        assert_eq!(field(&open_chain(rule), 2), "accept", "{rule}");
    }
}

/// A drop-policy input chain with one rule, beside named sets, an open chain and a loop.
fn open_chain(rule: &str) -> String {
    input(rule).replace(
        "table inet filter {\n",
        "table inet filter {\n\tset office {\n\t\ttype ipv4_addr\n\t\telements = { 10.1.1.1 comment \"a, b\", 10.1.1.2 }\n\t}\n\tset tcp_ports {\n\t\ttype inet_service\n\t\telements = { 22, 80,\n\t\t\t     443 }\n\t}\n\tchain open {\n\t\taccept\n\t}\n\tchain loop {\n\t\tjump loop\n\t}\n",
    )
}

#[test]
fn firewall_input_policy_and_manager() {
    let drop = input("iif \"lo\" accept\ntcp dport 22 accept");
    assert_eq!(fi(&drop), "nftables drop no no");
    for (text, want) in [
        // One family only.
        (drop.replace("table inet", "table ip"), "nftables accept"),
        (drop.replace("table inet", "table ip6"), "nftables accept"),
        // Two tables, one for each family.
        (
            format!(
                "{}{}",
                drop.replace("table inet", "table ip"),
                drop.replace("table inet", "table ip6")
            ),
            "nftables drop",
        ),
        // Tables that filter no IP packet of this host's input.
        (drop.replace("table inet", "table bridge"), "none accept"),
        (drop.replace("table inet", "table netdev"), "none accept"),
        (drop.replace("hook input", "hook forward"), "none accept"),
        (
            drop.replace("filter {\n\tchain", "filter {\n\tflags dormant\n\tchain"),
            "none accept",
        ),
        (
            drop.replace("policy drop", "policy accept"),
            "nftables accept",
        ),
        // A chain that only drops or rejects is no manager.
        (
            input("ip saddr 10.0.0.1 drop\ntcp dport 23 reject with tcp reset")
                .replace("policy drop", "policy accept"),
            "none accept",
        ),
        (
            input("").replace("policy drop", "policy accept"),
            "none accept",
        ),
        (input(""), "nftables drop"),
        // One chain that drops is enough, whatever another chain accepts.
        (
            format!(
                "{}{}",
                input("accept").replace("inet filter", "inet other"),
                input("")
            ),
            "nftables drop",
        ),
        (
            format!(
                "{}{}",
                input("").replace("inet filter", "inet firewalld"),
                input("")
            ),
            "mixed drop",
        ),
        (String::new(), "none accept"),
    ] {
        let value = fi(&text);
        assert!(value.starts_with(&format!("{want} ")), "{value}: {text}");
    }
    // Deep and long walks end, and count as an accept.
    let mut deep = String::from("table inet filter {\n");
    for i in 0..20 {
        deep.push_str(&format!("\tchain c{i} {{\n\t\tjump c{}\n\t}}\n", i + 1));
    }
    deep.push_str("\tchain c20 {\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tjump c0\n\t}\n}\n");
    assert_eq!(fi(&deep), "nftables accept no no");
    let mut wide = String::from("table inet filter {\n");
    for i in 0..10 {
        let jumps = format!("\t\tjump c{}\n", i + 1).repeat(10);
        wide.push_str(&format!("\tchain c{i} {{\n{jumps}\t}}\n"));
    }
    wide.push_str("\tchain c10 {\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tjump c0\n\t}\n}\n");
    assert_eq!(fi(&wide), "nftables accept no no");
}

#[test]
fn firewall_input_loopback_guard() {
    let v6 = "ip6 saddr ::1 drop";
    let v4 = "ip saddr 127.0.0.0/8 drop";
    let guard = |before: &str, v4: &str, v6: &str| {
        field(
            &input(&format!(
                "iif \"lo\" accept\n{before}\n{v4}\n{v6}\ntcp dport 22 accept"
            )),
            3,
        )
    };
    assert_eq!(guard("", v4, v6), "yes");
    assert_eq!(guard("", v4, ""), "no");
    assert_eq!(guard("", "", v6), "no");
    // Accepts before the drops.
    for (accept, want) in [
        ("ct state established,related accept", "yes"),
        ("ip protocol icmp accept", "yes"),
        ("icmpv6 type nd-router-advert accept", "yes"),
        ("ip saddr 10.0.0.0/8 accept", "yes"),
        (
            "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
            "yes",
        ),
        ("ip saddr != 127.0.0.0/8 accept", "yes"),
        ("udp sport 67 udp dport 68 accept", "yes"),
        ("ip daddr 224.0.0.251 udp dport 5353 accept", "yes"),
        ("ip6 daddr ff02::fb udp dport 5353 accept", "yes"),
        ("tcp dport 23 drop", "yes"),
        ("udp dport 5353 accept", "no"),
        ("udp dport 68 accept", "no"),
        ("tcp sport 67 tcp dport 68 accept", "no"),
        ("tcp dport 80 accept", "no"),
        ("ip saddr 0.0.0.0/0 accept", "no"),
        ("ip saddr 126.0.0.0/7 accept", "no"),
        ("ip saddr != 10.0.0.0/8 accept", "no"),
        ("ip6 saddr ::/64 accept", "no"),
        ("iifname \"eth0\" accept", "no"),
        ("ct state new accept", "no"),
        ("jump absent", "no"),
        // It can take the packet past the drops, to the accept after them.
        ("tcp dport 22 return", "no"),
        ("ct state established return", "yes"),
    ] {
        assert_eq!(guard(accept, v4, v6), want, "{accept}");
    }
    // The drops that count.
    for (drop, want) in [
        ("iif != \"lo\" ip saddr 127.0.0.0/8 drop", "yes"),
        (
            "iifname != \"lo\" ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop",
            "yes",
        ),
        ("ip saddr { 127.0.0.0/8, 10.0.0.0/8 } drop", "yes"),
        ("ip saddr 127.0.0.1 drop", "no"),
        ("ip saddr 127.0.0.0/9 drop", "no"),
        ("ip saddr 127.0.0.0/8 tcp dport 80 drop", "no"),
        ("ip saddr 127.0.0.0/8 iifname \"eth0\" drop", "no"),
        ("ip saddr 127.0.0.0/8 ip protocol tcp drop", "no"),
        ("ip saddr 127.0.0.0/8 ct state new drop", "no"),
        ("ip saddr 127.0.0.0/8 limit rate 1/second drop", "no"),
        ("ip saddr 127.0.0.0/8 xt match \"recent\" drop", "no"),
        ("ip saddr 127.0.0.0/8 log prefix \"x\"", "no"),
    ] {
        assert_eq!(guard("", drop, v6), want, "{drop}");
    }
    // A chain that lets in no loopback source needs no drop rule.
    let closed = input("iif \"lo\" accept\nip saddr 10.0.0.0/8 tcp dport 22 accept");
    assert_eq!(field(&closed, 3), "yes");
    let open = closed.replace("policy drop", "policy accept");
    assert_eq!(field(&open, 3), "no");
}

#[test]
fn ruled_ports() {
    let r = |rule: &str, protocol: &'static str| {
        ruled(&open_chain(rule), protocol, &[22, 80, 443, 9000])
    };
    for (rule, tcp, udp) in [
        ("tcp dport 22 accept", &[22][..], &[][..]),
        ("udp dport 22 accept", &[], &[22]),
        ("tcp dport { 22, 400-500 } accept", &[22, 443], &[]),
        ("tcp dport @tcp_ports accept", &[22, 80, 443], &[]),
        (
            "tcp dport vmap { 22 : accept, 80 : drop, 443 : jump open }",
            &[22, 443],
            &[],
        ),
        ("meta l4proto { tcp, udp } th dport 80 accept", &[80], &[80]),
        ("meta l4proto udp th dport 80 accept", &[], &[80]),
        ("tcp dport 22 jump open", &[22], &[]),
        ("tcp dport 22 goto open", &[22], &[]),
        ("ip saddr 10.0.0.0/8 tcp dport 22 accept", &[22], &[]),
        ("iifname \"eth0\" tcp dport 22 accept", &[22], &[]),
        ("tcp dport { 22, 80 } tcp dport != 80 accept", &[22], &[]),
        ("accept", &[], &[]),
        ("tcp dport != 1 accept", &[], &[]),
        ("tcp dport { 0-21, 23-65535 } accept", &[], &[]),
        ("tcp dport > 21 accept", &[], &[]),
        ("tcp dport @absent accept", &[], &[]),
        ("tcp sport 22 accept", &[], &[]),
        ("tcp dport 22 drop", &[], &[]),
        ("tcp dport 22 reject", &[], &[]),
        ("tcp dport 22 jump absent", &[], &[]),
        ("iif \"lo\" tcp dport 22 accept", &[], &[]),
        ("ct state established tcp dport 22 accept", &[], &[]),
    ] {
        assert_eq!(r(rule, "tcp"), tcp, "{rule}: tcp");
        assert_eq!(r(rule, "udp"), udp, "{rule}: udp");
    }
    let rule = open_chain("tcp dport 22 accept");
    for other in [
        rule.replace("hook input", "hook output"),
        rule.replace("filter {\n\tset", "filter {\n\tflags dormant\n\tset"),
        rule.replace("table inet", "table bridge"),
    ] {
        assert_eq!(ruled(&other, "tcp", &[22]), [0u16; 0], "{other}");
    }
}

/// A rule of one family does not rule the port for a socket that serves the other family too.
#[test]
fn ruled_ports_of_each_family() {
    let v4 = input("tcp dport 8080 accept").replace("table inet", "table ip");
    let v6 = v4.replace("table ip", "table ip6");
    let no_v6 = fixture("nft", "ufw-ipv6-no.nft");
    // The value for an IPv4, an IPv6 and a dual-family socket.
    for (ruleset, port, want) in [
        (v4.clone(), 8080, [true, false, false]),
        (v6.clone(), 8080, [false, true, false]),
        (format!("{v4}{v6}"), 8080, [true, true, true]),
        (input("tcp dport 8080 accept"), 8080, [true, true, true]),
        (
            input("ip saddr 10.0.0.0/8 tcp dport 8080 accept"),
            8080,
            [true, false, false],
        ),
        (
            input("meta nfproto ipv6 tcp dport 8080 accept"),
            8080,
            [false, true, false],
        ),
        (no_v6, 22, [true, false, false]),
        (String::new(), 8080, [false, false, false]),
    ] {
        let r = RuledPorts::read(&ruleset).unwrap();
        for local in [false, true] {
            let got = [V4, V6, BOTH].map(|f| r.has(&socket("tcp", port, local, f, &[])));
            assert_eq!(got, want, "{ruleset}");
        }
        let none = socket("tcp", port, false, (false, false), &[]);
        assert!(!r.has(&none));
    }
}

/// Accepts that are each narrow, and what they let in together.
#[test]
fn firewall_input_accepts_together() {
    let low = "tcp dport 0-32767";
    let high = "tcp dport 32768-65535";
    let (first, second) = ("ip saddr 0.0.0.0/1", "ip saddr 128.0.0.0/1");
    for (rules, want) in [
        (format!("{low} accept\n{high} accept"), "accept"),
        // One port more than half.
        (format!("{low} accept\ntcp dport 40000 accept"), "accept"),
        (format!("{low} accept\ntcp dport 22 accept"), "drop"),
        // Another match that does not narrow changes nothing.
        (
            format!("iifname \"eth0\" {low} accept\nct state new {high} jump open"),
            "accept",
        ),
        // Each protocol on its own.
        (
            format!("{low} accept\nudp dport 32768-65535 accept"),
            "drop",
        ),
        (
            format!("{low} accept\nmeta l4proto {{ tcp, udp }} th dport 32768-65535 accept"),
            "accept",
        ),
        (format!("{first} accept\n{second} accept"), "accept"),
        (format!("{first} accept\n{first} accept"), "drop"),
        (
            "ip6 saddr ::/1 accept\nip6 saddr 8000::/1 accept".to_string(),
            "accept",
        ),
        // One family each.
        (format!("{first} accept\nip6 saddr 8000::/1 accept"), "drop"),
        // Every source, for more than half of the ports and for fewer.
        (
            format!("{first} {low} accept\n{second} {low} accept\n{high} accept"),
            "accept",
        ),
        (
            format!("{first} accept\n{second} tcp dport 0-40000 accept"),
            "accept",
        ),
        (
            format!("{first} accept\n{second} tcp dport 0-1000 accept"),
            "drop",
        ),
        (
            format!("{first} {low} accept\n{second} {high} accept"),
            "drop",
        ),
        // The matches of the jump count too.
        (format!("{first} jump half\n{second} accept"), "drop"),
        // A match that narrows in another way cannot be made up for.
        (format!("iif \"lo\" {low} accept\n{high} accept"), "drop"),
        (
            format!("ct state established {first} accept\n{second} accept"),
            "drop",
        ),
        (format!("ip saddr @absent accept\n{second} accept"), "drop"),
    ] {
        let text = open_chain(&rules).replace(
            "\tchain open {\n",
            "\tchain half {\n\t\tip saddr 0.0.0.0/2 accept\n\t}\n\tchain open {\n",
        );
        assert_eq!(field(&text, 2), want, "{rules}");
    }
}

#[test]
fn seawall_tables_of_a_ruleset() {
    let loaded = fixture("nft", "restrict-port.nft");
    let flushed = fixture("nft", "restrict-port-flushed.nft");
    let read = |ruleset: &str, names: &[&str]| {
        let value = seawall_tables(ruleset, &tables(names)).unwrap();
        assert!(ValueForm::SeawallTables.check(&value), "{value:?}");
        value
    };
    assert_eq!(read(&loaded, &["seawall-p1"]), "seawall-p1 loaded");
    assert_eq!(read(&flushed, &["seawall-p1"]), "seawall-p1 missing");
    assert_eq!(
        read(&loaded, &["seawall-p2", "seawall-p1", "seawall-a"]),
        "seawall-a missing\nseawall-p1 loaded\nseawall-p2 missing"
    );
    assert_eq!(read(&loaded, &[]), "none");
    assert_eq!(read("", &["seawall-p1"]), "seawall-p1 missing");
    for other in [
        loaded.replace("table inet", "table ip"),
        loaded.replace("hook input", "hook output"),
        loaded.replace("seawall-p1 {\n", "seawall-p1 {\n\tflags dormant\n"),
    ] {
        assert_eq!(read(&other, &["seawall-p1"]), "seawall-p1 missing");
    }
}

/// A ruleset that is cut off, or that has another structure, gives no value.
#[test]
fn nft_input_refuses() {
    let whole = fixture("nft", "ufw-limit.nft");
    let cut = &whole[..whole.len() / 2];
    for text in [cut, "table inet filter {\n", "x\n", "table inet filter\n"] {
        let form = ParseError("nft printed a ruleset of an unexpected form");
        assert_eq!(firewall_input(text), Err(form));
        assert_eq!(RuledPorts::read(text), Err(form));
        assert_eq!(seawall_tables(text, &tables(&["seawall-p1"])), Err(form));
    }
}

// --- systemd_show -------------------------------------------------------------------------------

const SHOW_FORM: ParseError = ParseError("systemctl show printed an unexpected form");

fn unit_show(load: &str, file: &str, active: &str) -> String {
    format!("LoadState={load}\nActiveState={active}\nUnitFileState={file}\n")
}

#[test]
fn systemd_unit() {
    for (load, file, active, want) in [
        ("loaded", "enabled", "active", "enabled active"),
        ("loaded", "", "active", "- active"),
        ("masked", "masked", "active", "masked active"),
        ("not-found", "", "inactive", "not-found"),
        // The file of the unit was deleted while it runs, or after it failed.
        ("not-found", "", "active", "- active"),
        ("not-found", "", "failed", "- failed"),
    ] {
        let value = systemd_show::unit(&unit_show(load, file, active)).unwrap();
        assert_eq!(value, want);
        assert!(Fact::Unit.can_print(&value), "{value}");
    }
    // The properties are read by name, and others are skipped.
    assert_eq!(
        systemd_show::unit(
            "UnitFileState=static\nExecStart={ a=b }\nActiveState=active\nLoadState=loaded"
        )
        .as_deref(),
        Ok("static active")
    );
    let one = unit_show("loaded", "enabled", "active");
    for text in [
        String::new(),
        "\n\n".to_string(),
        format!("{one}\n{one}"),
        format!("{one}no property\n"),
        format!("{one}ActiveState=active\n"),
        one.replace("LoadState=loaded\n", ""),
        one.replace("ActiveState=active\n", ""),
        one.replace("UnitFileState=enabled\n", ""),
    ] {
        assert_eq!(systemd_show::unit(&text), Err(SHOW_FORM), "{text:?}");
    }
    // An unknown state is not a value of the fact.
    let unknown = systemd_show::unit(&unit_show("loaded", "enabled", "sleeping")).unwrap();
    assert!(!Fact::Unit.can_print(&unknown));
}

fn service_show(name: &str, kind: &str, active: &str, sub: &str, restarts: &str) -> String {
    format!("Type={kind}\nNRestarts={restarts}\nId={name}\nActiveState={active}\nSubState={sub}\n")
}

#[test]
fn systemd_active_units() {
    let text = [
        service_show("loop.service", "simple", "activating", "auto-restart", "2"),
        service_show("broken.service", "oneshot", "failed", "failed", "0"),
        // A running service whose file was deleted has no type.
        service_show("Gone.service", "", "active", "running", "0"),
        // A service that reloads or refreshes still runs.
        service_show(
            "reload.service",
            "notify-reload",
            "reloading",
            "reload",
            "9",
        ),
        service_show(
            "refresh.service",
            "simple",
            "refreshing",
            "refresh-extensions",
            "0",
        ),
        // This service ended between the list and its properties.
        service_show("ended.service", "oneshot", "inactive", "dead", "0"),
        service_show("ending.service", "simple", "deactivating", "stop", "0"),
    ]
    .join("\n");
    let value = active_units(&text).unwrap();
    assert_eq!(
        value,
        "Gone.service - active running 0\n\
         broken.service oneshot failed failed 0\n\
         loop.service simple activating auto-restart 2\n\
         refresh.service simple refreshing refresh-extensions 0\n\
         reload.service notify-reload reloading reload 9"
    );
    assert!(Fact::ActiveUnits.can_print(&value));

    let one = service_show("a.service", "simple", "active", "running", "0");
    for text in [
        format!("{one}no property\n"),
        format!("{one}Id=b.service\n"),
        format!("{one}\nId=b.service\n"),
        one.replace("Id=a.service\n", ""),
        one.replace("Type=simple\n", ""),
        one.replace("ActiveState=active\n", ""),
        one.replace("SubState=running\n", ""),
        one.replace("NRestarts=0\n", ""),
    ] {
        assert_eq!(active_units(&text), Err(SHOW_FORM), "{text:?}");
    }
    let none = Err(ParseError("systemctl show listed no active service"));
    for text in [
        String::new(),
        "\n".to_string(),
        service_show("a.service", "simple", "deactivating", "stop-sigterm", "0"),
    ] {
        assert_eq!(active_units(&text), none, "{text:?}");
    }
    // A service listed twice, and an unknown type, are not values of the fact.
    for text in [
        format!("{one}\n{one}"),
        service_show("a.service", "other", "active", "running", "0"),
    ] {
        assert!(!Fact::ActiveUnits.can_print(&active_units(&text).unwrap()));
    }
}

/// The approvers file: the fixtures made from the committed public keys of tests/fixtures/sshsig/.
#[test]
fn fixtures_approvers() {
    let list = approvers::parse(fixture("approvers", "two-keys").as_bytes()).unwrap();
    let ids: Vec<&str> = list.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["alice", "bob"]);
    let fingerprint = |name: &str| {
        let printed = fixture("sshsig", &format!("{name}.fingerprint"));
        printed.split(' ').nth(1).unwrap().to_string()
    };
    let value = approvers::approver_keys_value(&list);
    assert_eq!(
        value,
        format!(
            "alice {}\nbob {}",
            fingerprint("approver"),
            fingerprint("second")
        )
    );
    assert!(ValueForm::ApproverKeys.check(&value));

    let none = approvers::parse(fixture("approvers", "comments-only").as_bytes()).unwrap();
    assert!(none.is_empty());
    assert_eq!(approvers::approver_keys_value(&none), "none");
    assert_eq!(approvers::parse(b""), Ok(Vec::new()));

    assert_eq!(
        approvers::parse(fixture("approvers", "rsa-key").as_bytes()),
        Err(ApproversError::BadLine)
    );
}

/// An OpenSSH public key blob, base64 with padding.
fn key_blob(key_type: &str, key: &[u8], application: Option<&str>) -> Vec<u8> {
    let mut blob = Vec::new();
    let mut put = |bytes: &[u8]| {
        blob.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        blob.extend_from_slice(bytes);
    };
    put(key_type.as_bytes());
    put(key);
    if let Some(application) = application {
        put(application.as_bytes());
    }
    blob
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

/// The Ed25519 public key of the secret key `[n; 32]`, a point on the curve.
fn point(n: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
}

/// A key line for the key [`point`] of `n`.
fn key_line(id: &str, n: u8) -> String {
    format!(
        "{id} ssh-ed25519 {}",
        base64(&key_blob("ssh-ed25519", &point(n), None))
    )
}

#[test]
fn approvers_lines() {
    let sk = base64(&key_blob(
        "sk-ssh-ed25519@openssh.com",
        &point(9),
        Some("ssh:"),
    ));
    let good = [
        format!("{}\n", key_line("a", 1)),
        format!("{} a comment with spaces\n", key_line("a", 1)),
        format!("{}  a comment that starts with a space\n", key_line("a", 1)),
        format!("#\n# x y\n{}\n", key_line("a-0", 1)),
        format!("fido sk-ssh-ed25519@openssh.com {sk} yubikey\n"),
    ];
    for text in &good {
        let list = approvers::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text:?}: {e:?}"));
        assert_eq!(list.len(), 1, "{text:?}");
    }
    let fido = approvers::parse(good[4].as_bytes()).unwrap();
    assert_eq!(
        fido[0].key,
        PublicKey::SkEd25519 {
            key: point(9),
            application: "ssh:".to_string()
        }
    );

    let b64 = base64(&key_blob("ssh-ed25519", &point(1), None));
    let mut trailing = key_blob("ssh-ed25519", &point(1), None);
    // 32 bytes that are not an Ed25519 point: no signature could verify with them.
    let not_a_point = [2; 32];
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&not_a_point).is_err());
    trailing.push(0);
    let bad = [
        key_line("a", 1),
        format!("{}\n\n", key_line("a", 1)),
        "\n".to_string(),
        format!(" {}\n", key_line("a", 1)),
        format!("{} \n", key_line("a", 1)),
        format!("a  ssh-ed25519 {b64}\n"),
        "a ssh-ed25519\n".to_string(),
        format!("A ssh-ed25519 {b64}\n"),
        format!("-a ssh-ed25519 {b64}\n"),
        format!("{} ssh-ed25519 {b64}\n", "a".repeat(33)),
        format!("a ssh-ed25519 {b64}\r\n"),
        format!("a ssh-ed25519 {b64}\tcomment\n"),
        format!("a ssh-ed25519 {b64} caf\u{e9}\n"),
        format!("a ssh-rsa {b64}\n"),
        format!("a ssh-ed25519 {}\n", &b64[..b64.len() - 4]),
        format!("a ssh-ed25519 {b64}=\n"),
        // The type of the line differs from the type inside the blob.
        format!("a sk-ssh-ed25519@openssh.com {b64}\n"),
        format!("fido ssh-ed25519 {sk}\n"),
        // A trailing byte in the blob.
        format!("a ssh-ed25519 {}\n", base64(&trailing)),
        // A key that is not a point.
        format!(
            "a ssh-ed25519 {}\n",
            base64(&key_blob("ssh-ed25519", &not_a_point, None))
        ),
    ];
    for text in &bad {
        assert_eq!(
            approvers::parse(text.as_bytes()),
            Err(ApproversError::BadLine),
            "{text:?}"
        );
    }
}

/// The key id `invalid` is legal, and the value it gives passes the shared form check.
#[test]
fn approvers_key_id_invalid() {
    for text in [
        format!("{}\n", key_line("invalid", 1)),
        format!("{}\n{}\n", key_line("invalid", 1), key_line("bob", 2)),
    ] {
        let list = approvers::parse(text.as_bytes()).unwrap();
        let value = approvers::approver_keys_value(&list);
        assert!(value.starts_with("invalid SHA256:"), "{value:?}");
        assert!(ValueForm::ApproverKeys.check(&value), "{value:?}");
    }
}

#[test]
fn approvers_limits_and_repeats() {
    let lines = |n: u8| -> String {
        (0..n)
            .map(|i| format!("{}\n", key_line(&format!("k{i}"), i)))
            .collect()
    };
    let list = approvers::parse(format!("# 64 keys\n{}", lines(64)).as_bytes()).unwrap();
    assert_eq!(list.len(), 64);
    let value = approvers::approver_keys_value(&list);
    assert_eq!(value.lines().count(), 64);
    assert!(ValueForm::ApproverKeys.check(&value));
    assert_eq!(
        approvers::parse(lines(65).as_bytes()),
        Err(ApproversError::TooMany)
    );
    let twice_id = format!("{}\n{}\n", key_line("a", 1), key_line("a", 2));
    assert_eq!(
        approvers::parse(twice_id.as_bytes()),
        Err(ApproversError::DuplicateId)
    );
    let twice_key = format!("{}\n{}\n", key_line("a", 1), key_line("b", 1));
    assert_eq!(
        approvers::parse(twice_key.as_bytes()),
        Err(ApproversError::DuplicateKey)
    );
    let mut big = "#".repeat(MAX_OUTPUT - 1);
    big.push('\n');
    assert_eq!(approvers::parse(big.as_bytes()), Ok(Vec::new()));
    big.insert(0, '#');
    assert_eq!(
        approvers::parse(big.as_bytes()),
        Err(ApproversError::TooBig)
    );
}

#[test]
fn approvers_reasons() {
    let all = [
        ApproversError::BadLine,
        ApproversError::TooMany,
        ApproversError::DuplicateId,
        ApproversError::DuplicateKey,
        ApproversError::TooBig,
        ApproversError::Missing,
        ApproversError::NotRegular,
        ApproversError::BadOwner,
        ApproversError::BadMode,
    ];
    assert_eq!(all.map(ApproversError::reason), approvers::REASONS);
    for e in all {
        assert!(ValueForm::ApproverKeys.check(&format!("invalid {}", e.reason())));
    }
}

// --- accounts and groups --------------------------------------------------------------------------

const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];
const TODAY: u64 = 20_806;

/// A folder owned by the UID with the mode, for each home.
fn home(uid: u32, mode: u32) -> Option<FileMeta> {
    Some(FileMeta {
        kind: "directory",
        mode,
        uid,
        gid: 0,
    })
}

/// The value of `accounts` with `UID_MIN` 1000. Each home belongs to root with mode 0755, except
/// `/nonexistent`, which is absent.
fn accounts(passwd: &str, shadow: &str, group: &str) -> Result<String, ParseError> {
    accounts_value(
        &passwd_shadow::passwd(passwd)?,
        &AccountContext {
            shadow: &passwd_shadow::shadow(shadow)?,
            groups: &passwd_shadow::group(group)?,
            uid_min: 1000,
            today: TODAY,
        },
        |path| {
            Ok::<_, ParseError>(if path == "/nonexistent" {
                None
            } else {
                home(0, 0o755)
            })
        },
    )
}

#[test]
fn fixtures_accounts_and_groups() {
    let want = [
        (
            "debian-13",
            29,
            54,
            vec![
                "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0755 yes yes",
                "_apt 42 65534 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes absent yes -",
                "nobody 65534 65534 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes absent no -",
                "systemd-network 998 998 /usr/sbin/nologin locked -1 -1 -1 -1 1 no yes 0755 yes no",
                "seawall-read 999 989 /bin/sh locked -1 -1 -1 -1 -1 no yes 0755 yes no",
            ],
            vec!["root 0 -", "shadow 42 -", "adm 4 -"],
        ),
        (
            "ubuntu-24.04",
            34,
            62,
            vec![
                "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0755 yes yes",
                "tss 104 104 /bin/false locked -1 -1 -1 -1 -1 no yes 0755 yes no",
                "sync 4 65534 /bin/sync locked 0 99999 7 -1 -1 no yes 0755 yes no",
            ],
            vec!["root 0 -", "shadow 42 -", "adm 4 syslog"],
        ),
    ];
    for (distribution, accounts_count, groups_count, account_lines, group_lines) in want {
        let read = |file: &str| fixture("passwd_shadow", &format!("{distribution}.{file}"));
        let value = accounts(&read("passwd"), &read("shadow"), &read("group")).unwrap();
        assert!(Fact::Accounts.can_print(&value), "{value}");
        assert!(!value.contains(TOKEN), "{value}");
        let lines: Vec<&str> = value.split('\n').collect();
        assert_eq!(lines.len(), accounts_count, "{distribution}");
        for line in account_lines {
            assert!(
                lines.contains(&line),
                "{distribution}: {line} not in {value}"
            );
        }
        let value = groups_value(&passwd_shadow::group(&read("group")).unwrap()).unwrap();
        assert!(Fact::Groups.can_print(&value), "{value}");
        assert!(!value.contains(TOKEN), "{value}");
        let lines: Vec<&str> = value.split('\n').collect();
        assert_eq!(lines.len(), groups_count, "{distribution}");
        for line in group_lines {
            assert!(
                lines.contains(&line),
                "{distribution}: {line} not in {value}"
            );
        }
    }
}

#[test]
fn accounts_password_states() {
    // Field 2 of passwd, the shadow line, and fields 5 to 11 of the value.
    for (field, shadow, want) in [
        ("", "", "empty -1 -1 -1 -1 -1 no"),
        ("", "a:!:::::::", "empty -1 -1 -1 -1 -1 no"),
        ("*", "", "locked -1 -1 -1 -1 -1 no"),
        ("!x", "a::1:2:3:4:5:6:", "locked 2 3 4 5 6 no"),
        ("$y$hash", "", "in-passwd -1 -1 -1 -1 -1 no"),
        ("xx", "a:!:::::::", "in-passwd -1 -1 -1 -1 -1 no"),
        // An x with no shadow line: no password matches.
        ("x", "", "locked -1 -1 -1 -1 -1 no"),
        ("x", "b:$y$h:1::::::", "locked -1 -1 -1 -1 -1 no"),
        ("x", "a::20000:0:99999:7:::", "empty 0 99999 7 -1 -1 no"),
        ("x", "a:!:20000::::::", "locked -1 -1 -1 -1 -1 no"),
        ("x", "a:*:20000::::::", "locked -1 -1 -1 -1 -1 no"),
        ("x", "a:!$y$h:20000::::::", "locked -1 -1 -1 -1 -1 no"),
        (
            "x",
            "a:$y$h:20000:007:365:7:45:21000:",
            "set 7 365 7 45 21000 no",
        ),
        ("x", "a:x:20000::::::", "set -1 -1 -1 -1 -1 no"),
        // The first of two lines of one name counts.
        (
            "x",
            "a:!h:1:1:::::\na:h:1:2:::::",
            "locked 1 -1 -1 -1 -1 no",
        ),
        // The day of the last change: today, tomorrow, and 0, which asks for a new password.
        ("x", "a:h:20806::::::", "set -1 -1 -1 -1 -1 no"),
        ("x", "a:h:20807::::::", "set -1 -1 -1 -1 -1 yes"),
        ("x", "a:h:0::::::", "set -1 -1 -1 -1 -1 no"),
    ] {
        let value = accounts(
            &format!("a:{field}:1000:50::/h:/bin/sh\n"),
            shadow,
            "g:x:50:\n",
        );
        assert_eq!(
            value,
            Ok(format!("a 1000 50 /bin/sh {want} yes 0755 no no")),
            "{field:?} {shadow:?}"
        );
    }
}

#[test]
fn accounts_lines() {
    let line = |passwd: &str| accounts(passwd, "", "g:x:50:\n");
    let rest = "locked -1 -1 -1 -1 -1 no";
    for (passwd, want) in [
        // Leading blanks, comments, empty lines and leading zeros.
        (
            "  a:x:1000:50::/h:/bin/sh\n#b:x:1:1::/:/x\n\n \t\n \t#c\n",
            format!("a 1000 50 /bin/sh {rest} yes 0755 no no"),
        ),
        (
            "a:x:00:0050::/h:/s",
            format!("a 0 50 /s {rest} yes 0755 yes yes"),
        ),
        // The edges of UID_MIN and of a UID, and a GID with no group.
        (
            "a:x:999:51::/h:/s",
            format!("a 999 51 /s {rest} no 0755 yes no"),
        ),
        (
            "a:x:4294967295:4294967295::/h:/s",
            format!("a 4294967295 4294967295 /s {rest} no 0755 no no"),
        ),
        // An empty shell means /bin/sh. A shell can hold a colon, a blank and other bytes.
        (
            "a:x:0:50::/h:",
            format!("a 0 50 /bin/sh {rest} yes 0755 yes yes"),
        ),
        (
            "a:x:0:50::/h:/s:t u\\\u{e9}\r",
            format!("a 0 50 /s:t\\040u\\134\\303\\251\\015 {rest} yes 0755 yes yes"),
        ),
        (
            "a b:x:0:50::/h:/s",
            format!("a\\040b 0 50 /s {rest} yes 0755 yes yes"),
        ),
        // A home that is absent, empty or relative.
        (
            "a:x:0:50::/nonexistent:/s",
            format!("a 0 50 /s {rest} yes absent yes -"),
        ),
        (
            "a:x:0:50:::/s",
            format!("a 0 50 /s {rest} yes absent yes -"),
        ),
        (
            "a:x:0:50::h:/s",
            format!("a 0 50 /s {rest} yes absent yes -"),
        ),
    ] {
        let value = line(passwd).unwrap();
        assert_eq!(value, want, "{passwd:?}");
        assert!(Fact::Accounts.can_print(&value), "{value:?}");
    }
    // Two accounts keep the order of the file, also with one name.
    let two = line("b:x:1:50::/h:/s\na:x:0:50::/h:/s\nb:x:2:50::/h:/s").unwrap();
    let names: Vec<&str> = two.split('\n').map(|l| &l[..3]).collect();
    assert_eq!(names, ["b 1", "a 0", "b 2"]);
}

/// The home is asked for only with an absolute path, and an error of it changes one line only.
#[test]
fn accounts_ask_only_for_absolute_homes() {
    let read = |stat: &mut dyn FnMut(&str) -> Result<Option<FileMeta>, ParseError>| {
        accounts_value(
            &passwd_shadow::passwd("a:x:7:0::/a:/s\nb:x:7:0:::/s\nc:x:7:0::rel:/s\nd:x:7:0::/d:/s")
                .unwrap(),
            &AccountContext {
                shadow: &[],
                groups: &[],
                uid_min: 0,
                today: 0,
            },
            stat,
        )
    };
    let mut asked = Vec::new();
    let value = read(&mut |path| {
        asked.push(path.to_string());
        Ok(home(7, 0o4007))
    })
    .unwrap();
    assert_eq!(asked, ["/a", "/d"]);
    assert!(value.starts_with("a 7 0 /s locked -1 -1 -1 -1 -1 no no 4007 no yes\n"));
    let value = read(&mut |path| match path {
        "/a" => Err(ParseError("stat")),
        _ => Ok(home(7, 0o700)),
    })
    .unwrap();
    let homes: Vec<Vec<&str>> = value
        .split('\n')
        .map(|line| line.split(' ').skip(12).collect())
        .collect();
    assert_eq!(
        homes,
        [
            ["unreadable", "no", "-"],
            ["absent", "no", "-"],
            ["absent", "no", "-"],
            ["0700", "no", "yes"],
        ]
    );
    assert!(Fact::Accounts.can_print(&value), "{value}");
}

#[test]
fn passwd_shadow_and_group_refuse_other_lines() {
    let form = |file: &str| match file {
        "passwd" => "a line of /etc/passwd has an unexpected form",
        "shadow" => "a line of /etc/shadow has an unexpected form",
        _ => "a line of /etc/group has an unexpected form",
    };
    let good = [
        ("passwd", "a:x:0:0::/:/s"),
        ("shadow", "a:x:::::::"),
        ("group", "a:x:0:"),
    ];
    let bad = [
        ("passwd", "a"),
        ("passwd", "a:x:0:0::/"),
        ("passwd", ":x:0:0::/:/s"),
        ("passwd", "a:x:+0:0::/:/s"),
        ("passwd", "a:x:-1:0::/:/s"),
        ("passwd", "a:x::0::/:/s"),
        ("passwd", "a:x:0:::/:/s"),
        ("passwd", "a:x:4294967296:0::/:/s"),
        ("passwd", "a:x:0:0x1::/:/s"),
        ("passwd", "a:x: 0:0::/:/s"),
        ("passwd", "+::::::"),
        ("passwd", "+a:x:0:0::/:/s"),
        ("passwd", "-a:x:0:0::/:/s"),
        ("shadow", "a:x::::::"),
        ("shadow", "a:x::::::::"),
        ("shadow", "a:x:-1::::::"),
        ("shadow", "a:x::x:::::"),
        ("shadow", "a:x:::::::x"),
        ("shadow", "a:x::::::4294967296:"),
        ("shadow", "+a:x:::::::"),
        ("shadow", ":x:::::::"),
        ("group", "a:x:0"),
        ("group", "a:x::"),
        ("group", "a:x:0:b:c"),
        ("group", "a:x:-1:"),
        ("group", "a:x:4294967296:"),
        ("group", "+:::"),
        ("group", "-a:x:0:"),
        ("group", ":x:0:"),
    ];
    let read = |file: &str, line: &str| {
        let text = |name: &str| {
            let good = good.iter().find(|(f, _)| *f == name).unwrap().1;
            if name == file {
                format!("{good}\n{line}\n")
            } else {
                format!("{good}\n")
            }
        };
        accounts(&text("passwd"), &text("shadow"), &text("group"))
    };
    for (file, line) in good {
        assert!(read(file, line).is_ok(), "{file} {line:?}");
    }
    for (file, line) in bad {
        assert_eq!(
            read(file, line),
            Err(ParseError(form(file))),
            "{file} {line:?}"
        );
    }
    for empty in ["", "\n", "# a\n"] {
        assert_eq!(
            accounts(empty, "", ""),
            Err(ParseError("/etc/passwd holds no account"))
        );
        assert_eq!(
            passwd_shadow::group(empty).and_then(|g| groups_value(&g)),
            Err(ParseError("/etc/group holds no group"))
        );
    }
}

#[test]
fn groups_lines() {
    for (text, want) in [
        ("g:x:0077:a,b\n h::5:", "g 77 a,b\nh 5 -"),
        ("g:x:1: a,, \tb,", "g 1 a,b"),
        ("g:x:1:,", "g 1 -"),
        ("g h:x:1:a b,c\\", "g\\040h 1 a\\040b,c\\134"),
    ] {
        let value = groups_value(&passwd_shadow::group(text).unwrap()).unwrap();
        assert_eq!(value, want, "{text:?}");
        assert!(Fact::Groups.can_print(&value), "{value:?}");
    }
}

#[test]
fn owner_names() {
    let account = |name: &str, id: u32| format!("{name}:x:{id}:0::/:/s\n");
    let cases = [
        // Id 0 is always root, with a second name before or after it, or with no name.
        (account("toor", 0) + &account("root", 0), 0, "root"),
        (account("root", 0) + &account("toor", 0), 0, "root"),
        (account("toor", 0), 0, "root"),
        (account("a", 1), 0, "root"),
        // The first name of another id, and a number for an id with no name.
        (account("a", 7) + &account("b", 7), 7, "a"),
        (account("a", 7), 8, "8"),
        // Another id never prints root.
        (account("root", 1000), 1000, "1000"),
        (account("root", 1000) + &account("a", 1000), 1000, "1000"),
        (account("a b\u{e9}", 7), 7, "a\\040b\\303\\251"),
    ];
    for (text, id, want) in &cases {
        let accounts = passwd_shadow::passwd(text).unwrap();
        assert_eq!(owner_name(&accounts, *id), *want, "{text:?}");
        let group: String = text.lines().map(|l| l.replace("0::/:/s", "\n")).collect();
        let groups = passwd_shadow::group(&group).unwrap();
        assert_eq!(group_name(&groups, *id), *want, "{group:?}");
    }
}

// --- shells, root_path and UID_MIN ------------------------------------------------------------------

#[test]
fn shells_lines() {
    for (text, want) in [
        ("", "none"),
        ("# /bin/sh\n\n", "none"),
        ("/bin/sh\n/bin/bash", "/bin/sh\n/bin/bash"),
        (
            "  /bin/sh # note\n/bin/x#y\n/bin/z w\n",
            "/bin/sh\n/bin/x\n/bin/z",
        ),
        // Text before the first slash is dropped, and a # before it skips the line.
        ("sh /bin/sh\nx#/bin/no\nbash\n", "/bin/sh"),
        ("/bin/s\u{e9}\\\r\n", "/bin/s\\303\\251\\134"),
        ("/bin/sh\n/bin/sh\n", "/bin/sh\n/bin/sh"),
    ] {
        let value = shell_settings::shells(text);
        assert_eq!(value, want, "{text:?}");
        assert!(Fact::Shells.can_print(&value), "{value:?}");
    }
}

#[test]
fn uid_min_forms() {
    let error = ParseError("UID_MIN of /etc/login.defs is not a decimal number");
    for (text, want) in [
        ("", Ok(1000)),
        ("#UID_MIN 5\nSYS_UID_MIN 7\nUID_MINX 8\n", Ok(1000)),
        ("UID_MIN", Ok(1000)),
        ("UID_MIN\t\t 2000", Ok(2000)),
        ("UID_MIN 2000\nUID_MIN 3000\n", Ok(3000)),
        ("  UID_MIN \"2100\"  \n", Ok(2100)),
        ("UID_MIN 0", Ok(0)),
        ("UID_MIN 4294967295", Ok(4_294_967_295)),
        ("UID_MIN 4294967296", Err(error)),
        ("UID_MIN 02000", Err(error)),
        ("UID_MIN 0x900", Err(error)),
        ("UID_MIN 2200 # c", Err(error)),
        ("UID_MIN -1", Err(error)),
        ("UID_MIN \"\"", Err(error)),
    ] {
        assert_eq!(uid_min(text), want, "{text:?}");
    }
}

#[test]
fn environment_path_forms() {
    let some = |path: &str| Ok(Some(path.to_string()));
    for (text, want) in [
        ("", Ok(None)),
        ("XPATH=/a\nPATHX=/b\nPATH =/c\n#PATH=/d\n", Ok(None)),
        ("PATH=/a:/b", some("/a:/b")),
        ("  export PATH='/x:/y'\n", some("/x:/y")),
        ("PATH=\"/x:/y\"\n", some("/x:/y")),
        ("PATH=/a#b", some("/a")),
        ("PATH=/first\nPATH=/second\nA=/c\n", some("/second")),
        ("PATH=\"/q\" # note", some("/q\" ")),
        ("PATH=/a:$HOME", some("/a:$HOME")),
        ("PATH=/a\"", some("/a\"")),
        ("PATH=\"/a", some("/a")),
        ("PATH=/a  ", some("/a  ")),
        ("PATH=/a\r\n", some("/a\r")),
        ("PATH=\n", some("")),
        // A name with no value removes the variable.
        ("PATH=/a\nPATH\n", Ok(None)),
        // A comment does not continue.
        ("# c \\\nPATH=/a#x\\\n", some("/a")),
    ] {
        assert_eq!(environment_path(text), want, "{text:?}");
    }
    let continues = ParseError("a line of /etc/environment continues on the next line");
    for text in ["PATH=/a\\\n:/b", "A=1\\ \nPATH=/a\n", "PATH=/a\nB=\\"] {
        assert_eq!(environment_path(text), Err(continues), "{text:?}");
    }
}

#[test]
fn root_folders_and_root_path() {
    let default = vec![
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    let current = [vec!["."], default.clone()].concat();
    for (login_defs, environment, want) in [
        // With no ENV_SUPATH, the built-in folders of su and login.
        ("", "", default.clone()),
        (
            "ENV_PATH PATH=/user\n#ENV_SUPATH /no\n",
            "",
            default.clone(),
        ),
        ("", "PATH=/bin:/c", [default, vec!["/c"]].concat()),
        ("ENV_SUPATH PATH=/a:/b\n", "PATH=/c", vec!["/a", "/b", "/c"]),
        // The last entry, with and without PATH=.
        (
            "ENV_SUPATH PATH=/one\n  ENV_SUPATH\t\"PATH=/two:/x\"\n#ENV_SUPATH /no\n",
            "",
            vec!["/two", "/x"],
        ),
        ("ENV_SUPATH /a:/b", "", vec!["/a", "/b"]),
        // Each folder once, and each empty element as the current folder.
        (
            "ENV_SUPATH PATH=/a:/b:/a",
            "PATH=/b:/c:/a",
            vec!["/a", "/b", "/c"],
        ),
        ("ENV_SUPATH PATH=:/a::/b:", "PATH=.", vec![".", "/a", "/b"]),
        ("ENV_SUPATH PATH=\n", "", vec!["."]),
        ("ENV_SUPATH /s", "PATH=", vec!["/s", "."]),
        (
            "ENV_SUPATH /s",
            "PATH=bin:../x:~/y",
            vec!["/s", "bin", "../x", "~/y"],
        ),
        ("ENV_SUPATH /s", "PATH=/a b:/a/", vec!["/s", "/a b", "/a/"]),
        // The name alone: the current folder, then the folders without that entry.
        ("ENV_SUPATH", "", current.clone()),
        ("\tENV_SUPATH \t\r\n", "", current.clone()),
        ("ENV_SUPATH /a\nENV_SUPATH\n", "", vec![".", "/a"]),
        ("ENV_SUPATH\nENV_SUPATH /a\n", "", vec!["/a"]),
        (
            "ENV_SUPATH\nENV_SUPATHX\n#ENV_SUPATH /no\n",
            "PATH=/bin:/c",
            [current, vec!["/c"]].concat(),
        ),
    ] {
        assert_eq!(
            root_folders(login_defs, environment).unwrap(),
            want,
            "{login_defs:?} {environment:?}"
        );
    }
    assert!(root_folders("", "PATH=/a\\\n").is_err());

    let folders = ["/a", "/gone", ".", "bin", "/b c"].map(str::to_string);
    let mut asked = Vec::new();
    let value = root_path_value(
        &folders,
        |path| {
            asked.push(path.to_string());
            Ok::<_, ParseError>(match path {
                "/gone" => None,
                "/a" => home(0, 0o755),
                _ => Some(FileMeta {
                    kind: "file",
                    mode: 0o1777,
                    uid: 7,
                    gid: 8,
                }),
            })
        },
        |path| {
            assert_eq!(path, "/gone");
            Ok(home(9, 0o1777).unwrap())
        },
        |uid| format!("u{uid}"),
        |gid| format!("g{gid}"),
    )
    .unwrap();
    assert_eq!(
        value,
        "/a directory 0755 u0 g0\n/gone absent 1777 u9 g0\n. relative - - -\nbin relative - - -\n\
         /b\\040c file 1777 u7 g8"
    );
    assert_eq!(asked, ["/a", "/gone", "/b c"]);
    assert!(Fact::RootPath.can_print(&value));
    let failed = root_path_value(
        &folders,
        |_| Err(ParseError("stat")),
        |_| panic!("no folder is absent"),
        |_| String::new(),
        |_| String::new(),
    );
    assert_eq!(failed, Err(ParseError("stat")));
    // An absent folder whose parent cannot be read.
    let failed = root_path_value(
        &folders,
        |_| Ok(None),
        |_| Err(ParseError("parent")),
        |_| String::new(),
        |_| String::new(),
    );
    assert_eq!(failed, Err(ParseError("parent")));
}

#[test]
fn fixtures_login_files() {
    for distribution in DISTRIBUTIONS {
        let read = |file: &str| fixture("shell_settings", &format!("{distribution}.{file}"));
        assert_eq!(uid_min(&read("login.defs")), Ok(1000), "{distribution}");
        let shells = shell_settings::shells(&read("shells"));
        assert!(
            shells.starts_with("/bin/sh\n/usr/bin/sh\n/bin/bash\n"),
            "{shells}"
        );
        assert_eq!(
            shells.lines().count(),
            if distribution == "debian-13" { 8 } else { 9 }
        );
        assert!(Fact::Shells.can_print(&shells));
        let mut want = vec![
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ];
        if distribution == "ubuntu-24.04" {
            want.extend(["/usr/games", "/usr/local/games", "/snap/bin"]);
        }
        let folders = root_folders(&read("login.defs"), &read("environment")).unwrap();
        assert_eq!(folders, want, "{distribution}");
    }
}

// --- shell_settings ---------------------------------------------------------------------------------

/// The value of `shell_settings` for a login shell with these files.
fn settings(files: &LoginFiles) -> String {
    let value = shell_settings::shell_settings(files);
    assert!(Fact::ShellSettings.can_print(&value), "{value:?}");
    value
}

/// The umask and the `TMOUT` words of a file on its own, such as `022` and `900 readonly`.
fn script(text: &str) -> (String, String) {
    let value = settings(&LoginFiles {
        profile: text.to_string(),
        ..LoginFiles::default()
    });
    let lines: Vec<&str> = value.split('\n').collect();
    let umask = lines[0].split(' ').nth(1).unwrap().to_string();
    assert_eq!(lines[1], format!("umask_root {umask} -"));
    (umask, lines[2].strip_prefix("tmout ").unwrap().to_string())
}

#[test]
fn umask_commands() {
    for (text, want) in [
        ("", "unset"),
        ("umask 022", "022"),
        ("umask 0027\n", "027"),
        ("umask 7", "007"),
        ("umask 1777", "777"),
        ("umask 01022", "022"),
        ("umask 10022", "other"),
        ("umask 8", "other"),
        ("umask u=rwx,g=rx,o=", "other"),
        ("umask $MASK", "other"),
        ("umask \"$(cat /m)\"", "other"),
        ("umask `cat /m`", "other"),
        ("umask \"027\"", "027"),
        ("umask '027'", "027"),
        ("umask 0\\\n27", "027"),
        ("umask 077 022", "077"),
        ("umask 022\r\n", "other"),
        // Options, and a umask that only prints.
        ("umask 027; umask", "027"),
        ("umask 027; umask -S", "027"),
        ("umask 027; umask -p", "027"),
        ("umask 027; umask -S 022", "022"),
        ("umask 027; umask -p 022", "022"),
        ("umask 027; umask -- 022", "022"),
        ("umask 027; umask -x 022", "other"),
        // The last one wins.
        ("umask 027\numask 022", "022"),
        ("umask 022\n\numask 027\n", "027"),
        // Redirections are no arguments.
        ("umask 077; umask 022 2>/dev/null", "022"),
        ("umask 077; umask 022 > /dev/null 2>&1", "022"),
        ("umask 077; >/dev/null umask 022", "022"),
        ("umask 077; umask 022 &>/dev/null", "022"),
        ("umask 077; umask >/tmp/022", "077"),
        ("umask 077; echo a >&2 && umask 022", "022"),
        // Where a command starts.
        ("true && umask 022", "022"),
        ("true || umask 022", "022"),
        ("true | umask 022", "022"),
        ("true & umask 022", "022"),
        ("if true; then umask 022; else umask 027; fi", "027"),
        ("while true; do umask 022; done", "022"),
        ("if umask 022; then :; fi", "022"),
        ("! umask 022", "022"),
        ("time umask 022", "022"),
        ("{ umask 022; }", "022"),
        ("f() { umask 022; }", "022"),
        ("f() {\n\tumask 022\n}", "022"),
        ("function f { umask 022; }", "022"),
        ("X=1 umask 022", "022"),
        ("X=$(date) Y='a b' umask 022", "022"),
        ("a=(x y) umask 022", "022"),
        ("command umask 022", "022"),
        ("command -p umask 022", "022"),
        ("builtin umask 022", "022"),
        ("X=1 builtin command umask 022", "022"),
        ("\\umask 022", "022"),
        ("'umask' 022", "022"),
        ("umask 027; command -v umask 022", "027"),
        ("umask 027; echo umask 022", "027"),
        ("umask 027; echo $(date) umask 022", "027"),
        ("umask 027; xumask 022; umask022", "027"),
        // Comments.
        ("umask 027 # umask 022", "027"),
        ("umask 027\n# umask 022\n\t#umask 022", "027"),
        ("umask 027;# umask 022\n", "027"),
        ("umask 027; echo a#b; umask 022", "022"),
        ("umask 027; echo ${#x}; umask 022", "022"),
        ("umask 027; echo $(id)#; umask 022", "022"),
        ("# don't\numask 022", "022"),
        // Quotes.
        ("umask 027; echo 'a; umask 022'", "027"),
        ("umask 027; echo 'a\numask 022\n'", "027"),
        ("umask 027; echo \"a\numask 022\n\"", "027"),
        ("umask 027; echo \"a\\\"; umask 022\"", "027"),
        ("umask 027; echo it\\'s; umask 022", "022"),
        ("umask 027; echo $'it\\'s'; umask 022", "022"),
        ("umask 027; echo 'a\\'; umask 022", "022"),
        ("umask 027; echo \"it's\"; umask 022", "022"),
        ("umask 027; echo \"$(echo \")\" ')')\"; umask 022", "022"),
        // Parentheses and backquotes are another shell.
        ("umask 027; (umask 022)", "027"),
        ("umask 027; (cd /; umask 022)\n", "027"),
        ("umask 027; x=$(umask 022)", "027"),
        ("umask 027; x=$(true; umask 022; echo $(umask 022))", "027"),
        ("umask 027; echo `true; umask 022`", "027"),
        ("umask 027; echo `true # c`; umask 022", "022"),
        ("umask 027; cat <(true; umask 022)", "027"),
        ("umask 027; ( # it's (\numask 022\n); umask 026", "026"),
        // Case patterns.
        ("umask 027; case x in x) umask 022;; esac", "022"),
        ("umask 027; case x in (x) umask 022;; esac", "022"),
        ("case $X in\n a|b)\n  :;;\nesac\numask 022", "022"),
        // A here-document that holds an apostrophe hides the rest.
        ("umask 027\ncat <<E\ndon't\nE\numask 022\n", "other"),
        (
            "umask 027\ncat <<-E >/dev/null\ntext\nE\numask 022\n",
            "022",
        ),
        // An open quote, parenthesis or backquote at the end.
        ("umask 027\necho 'a", "other"),
        ("umask 027\necho \"a", "other"),
        ("umask 027\necho (a", "other"),
        ("umask 027\necho `a", "other"),
        ("echo $(a \")\"", "other"),
    ] {
        assert_eq!(script(text).0, want, "{text:?}");
    }
}

#[test]
fn tmout_commands() {
    for (text, want) in [
        ("", "unset not-readonly"),
        ("TMOUT=900", "900 not-readonly"),
        ("TMOUT=0", "0 not-readonly"),
        ("TMOUT=0900", "900 not-readonly"),
        ("TMOUT='900'", "900 not-readonly"),
        ("A=1 TMOUT=\"900\" B=2", "900 not-readonly"),
        ("TMOUT=", "other not-readonly"),
        ("TMOUT=15m", "other not-readonly"),
        ("TMOUT=-1", "other not-readonly"),
        ("TMOUT=$X", "other not-readonly"),
        ("TMOUT=2147483647", "2147483647 not-readonly"),
        ("TMOUT=2147483648", "other not-readonly"),
        ("TMOUT=900; TMOUT+=1", "other not-readonly"),
        ("TMOUT=900; TMOUT[0]=1", "other not-readonly"),
        ("XTMOUT=900; TMOUTX=900; tmout=900", "unset not-readonly"),
        ("export TMOUT=900", "900 not-readonly"),
        ("export A=1 TMOUT=900", "900 not-readonly"),
        ("TMOUT=900; export TMOUT", "900 not-readonly"),
        ("declare -x TMOUT=900", "900 not-readonly"),
        ("readonly TMOUT=900", "900 readonly"),
        ("TMOUT=900; readonly TMOUT", "900 readonly"),
        ("TMOUT=900\nreadonly TMOUT\nexport TMOUT\n", "900 readonly"),
        ("declare -r TMOUT=900", "900 readonly"),
        ("declare -x -r TMOUT=900", "900 readonly"),
        ("typeset -xr TMOUT=600", "600 readonly"),
        ("readonly -- TMOUT=600", "600 readonly"),
        ("readonly OTHER=1; TMOUT=600", "600 not-readonly"),
        ("readonly TMOUT", "unset readonly"),
        (
            "TMOUT=600; readonly -p; readonly -f TMOUT",
            "600 not-readonly",
        ),
        // Nothing changes a read-only variable.
        ("readonly TMOUT=900; TMOUT=5", "900 readonly"),
        ("readonly TMOUT=900; unset TMOUT", "900 readonly"),
        ("readonly TMOUT=900; echo 'a", "900 readonly"),
        // An assignment before a command holds only for the command.
        ("TMOUT=1 true", "unset not-readonly"),
        ("TMOUT=900; TMOUT=1 read x", "900 not-readonly"),
        ("TMOUT=900; unset TMOUT", "unset not-readonly"),
        ("TMOUT=900; unset -v A TMOUT", "unset not-readonly"),
        ("TMOUT=900; unset -f TMOUT", "900 not-readonly"),
        ("TMOUT=900; unset A", "900 not-readonly"),
        ("TMOUT=900 # TMOUT=1", "900 not-readonly"),
        ("(TMOUT=900)", "unset not-readonly"),
        ("echo TMOUT=900", "unset not-readonly"),
        ("TMOUT=900; echo 'a", "other not-readonly"),
    ] {
        assert_eq!(script(text).1, want, "{text:?}");
    }
}

/// The files of a login shell whose source points are those of the distributions.
fn login_files() -> LoginFiles {
    LoginFiles {
        profile: "if true; then . /etc/bash.bashrc; fi\n\
                  for i in /etc/profile.d/*.sh; do . $i; done\n"
            .to_string(),
        root_profile: "[ -f ~/.bashrc ] && . ~/.bashrc\n".to_string(),
        ..LoginFiles::default()
    }
}

fn lines(system: &str, root: &str, tmout: &str) -> String {
    format!("umask_system {system} -\numask_root {root} -\ntmout {tmout}")
}

/// A line after a source point wins over the sourced file, and a line before it does not.
#[test]
fn the_order_of_the_login_files() {
    let set = |umask: &str, tmout: &str| format!("umask {umask}\nTMOUT={tmout}\n");
    let base = login_files();
    let mut files = base.clone();
    assert_eq!(
        settings(&files),
        lines("unset", "unset", "unset not-readonly")
    );
    files.profile = set("001", "1") + &base.profile;
    assert_eq!(settings(&files), lines("001", "001", "1 not-readonly"));
    files.bash_bashrc = set("002", "2");
    assert_eq!(settings(&files), lines("002", "002", "2 not-readonly"));
    // Between the two source points.
    files.profile = files
        .profile
        .replace("fi\n", &format!("fi\n{}", set("003", "3")));
    assert_eq!(settings(&files), lines("003", "003", "3 not-readonly"));
    files.profile_d = vec![
        ("a.sh".to_string(), set("004", "4")),
        ("b.sh".to_string(), set("005", "5")),
    ];
    assert_eq!(settings(&files), lines("005", "005", "5 not-readonly"));
    files.profile += &set("006", "6");
    assert_eq!(settings(&files), lines("006", "006", "6 not-readonly"));
    // The files of root change umask_root only.
    files.root_profile = set("007", "7") + &base.root_profile;
    assert_eq!(settings(&files), lines("006", "007", "6 not-readonly"));
    files.root_bashrc = set("010", "8");
    assert_eq!(settings(&files), lines("006", "010", "6 not-readonly"));
    files.root_profile += &set("011", "9");
    assert_eq!(settings(&files), lines("006", "011", "6 not-readonly"));
    // A readonly in a sourced file keeps its value.
    files.profile_d[0].1 = "readonly TMOUT=600\n".to_string();
    assert_eq!(settings(&files), lines("006", "011", "600 readonly"));
    // An open quote in a sourced file ends at that file.
    files.bash_bashrc = "echo 'a\n".to_string();
    files.profile_d.clear();
    files.root_profile = base.root_profile.clone();
    files.root_bashrc.clear();
    files.profile = base.profile.clone();
    assert_eq!(
        settings(&files),
        lines("other", "other", "other not-readonly")
    );
    files.profile += &set("022", "5");
    assert_eq!(settings(&files), lines("022", "022", "5 not-readonly"));
}

#[test]
fn the_source_points() {
    let mut files = LoginFiles {
        bash_bashrc: "umask 001".to_string(),
        profile_d: vec![("a.sh".to_string(), "umask 002".to_string())],
        root_bashrc: "umask 003".to_string(),
        ..LoginFiles::default()
    };
    // A file with no reference is not read.
    assert_eq!(
        settings(&files),
        lines("unset", "unset", "unset not-readonly")
    );
    for (profile, want) in [
        (". /etc/bash.bashrc", "001"),
        ("source /etc/bash.bashrc", "001"),
        ("[ -f /etc/bash.bashrc ] && . \"/etc/bash.bashrc\"", "001"),
        ("command . /etc/bash.bashrc", "001"),
        ("[ -f /etc/bash.bashrc ]", "unset"),
        ("# . /etc/bash.bashrc", "unset"),
        (". /etc/other", "unset"),
        (". /etc/bash.bashrc; umask 027; . /etc/bash.bashrc", "001"),
        ("umask 027; . /etc/bash.bashrc; umask 026", "026"),
        ("for i in /etc/profile.d/*.sh; do . $i; done", "002"),
        (
            "for i in $(run-parts --regex '^[a-z)]*$' /etc/profile.d); do . $i; done",
            "002",
        ),
        ("for i in /etc/other.d/*.sh; do . $i; done", "unset"),
        ("ls /etc/profile.d", "unset"),
    ] {
        files.profile = profile.to_string();
        assert_eq!(
            settings(&files),
            lines(want, want, "unset not-readonly"),
            "{profile:?}"
        );
    }
    files.profile.clear();
    for (root_profile, want) in [
        (". ~/.bashrc", "003"),
        (
            "if [ -f \"$HOME/.bashrc\" ]; then\n. \"$HOME/.bashrc\"\nfi",
            "003",
        ),
        ("source /root/.bashrc", "003"),
        (". /etc/bash.bashrc", "unset"),
        ("#. ~/.bashrc", "unset"),
    ] {
        files.root_profile = root_profile.to_string();
        assert_eq!(
            settings(&files),
            lines("unset", want, "unset not-readonly"),
            "{root_profile:?}"
        );
    }
}

/// Debian's `run-parts` pattern lists fewer names than the glob of Ubuntu.
#[test]
fn the_names_of_profile_d() {
    let glob = "for i in /etc/profile.d/*.sh; do . $i; done";
    let run_parts = "for i in $(run-parts --list /etc/profile.d); do . $i; done";
    for (name, listed) in [
        ("a.sh", true),
        ("a.b.sh", true),
        ("_a-1.sh", true),
        ("0.sh", true),
        ("a+b.sh", false),
        ("-a.sh", false),
        ("a b.sh", false),
        ("\u{e9}.sh", false),
        (".sh", false),
        ("a.txt", false),
    ] {
        for (profile, read) in [(glob, true), (run_parts, listed)] {
            let files = LoginFiles {
                profile: profile.to_string(),
                profile_d: vec![(name.to_string(), "umask 022".to_string())],
                ..LoginFiles::default()
            };
            let want = if read { "022" } else { "unset" };
            assert_eq!(
                settings(&files),
                lines(want, want, "unset not-readonly"),
                "{name:?} {profile:?}"
            );
        }
    }
}

/// The recorded login files of a distribution.
fn recorded_files(distribution: &str) -> LoginFiles {
    let read = |file: &str| fixture("shell_settings", &format!("{distribution}.{file}"));
    let prefix = format!("{distribution}.profile.d.");
    LoginFiles {
        profile: read("profile"),
        bash_bashrc: read("bash.bashrc"),
        profile_d: fixture_names("shell_settings", &prefix)
            .iter()
            .map(|name| {
                let file = name.strip_prefix(&prefix).unwrap();
                (
                    file.strip_suffix(".txt").unwrap().to_string(),
                    fixture("shell_settings", name),
                )
            })
            .collect(),
        root_profile: read("root.profile"),
        root_bashrc: read("root.bashrc"),
    }
}

/// The recorded files set nothing. With a line added, the value is the one that a login bash of
/// each distribution showed for the same line.
#[test]
fn fixtures_shell_settings() {
    for distribution in DISTRIBUTIONS {
        let clean = recorded_files(distribution);
        assert!(clean.profile_d.len() >= 3, "{distribution}");
        let unset = "unset not-readonly";
        assert_eq!(
            settings(&clean),
            lines("unset", "unset", unset),
            "{distribution}"
        );
        // Every file is read to its end: no quote or parenthesis stays open.
        for (name, text) in &clean.profile_d {
            assert_eq!(script(&format!("{text}\numask 022\n")).0, "022", "{name}");
        }
        for text in [
            &clean.profile,
            &clean.bash_bashrc,
            &clean.root_profile,
            &clean.root_bashrc,
        ] {
            let steps = read_script(&format!("{text}\numask 022\n"));
            assert_eq!(
                steps.last(),
                Some(&shell_settings::Step::Umask(
                    shell_settings::Setting::Number(0o22)
                )),
                "{distribution}"
            );
        }

        let extra = |files: &mut LoginFiles, name: &str, text: &str| {
            files.profile_d.push((name.to_string(), text.to_string()));
        };
        let check = |change: &dyn Fn(&mut LoginFiles), want: String| {
            let mut files = clean.clone();
            change(&mut files);
            assert_eq!(settings(&files), want, "{distribution}");
        };
        check(
            &|f| {
                extra(f, "zz.sh", "umask 027\n");
                f.profile += "umask 022\n";
            },
            lines("022", "022", unset),
        );
        check(
            &|f| {
                extra(f, "zz.sh", "umask 027\n");
                f.profile.insert_str(0, "umask 022\n");
            },
            lines("027", "027", unset),
        );
        check(
            &|f| {
                f.root_bashrc += "umask 027\n";
                f.root_profile += "umask 022\n";
            },
            lines("unset", "022", unset),
        );
        check(
            &|f| {
                f.root_bashrc += "umask 027\n";
                f.root_profile.insert_str(0, "umask 022\n");
            },
            lines("unset", "027", unset),
        );
        check(
            &|f| {
                extra(f, "zz.sh", "TMOUT=600\n");
                f.profile += "TMOUT=0\n";
            },
            lines("unset", "unset", "0 not-readonly"),
        );
        check(
            &|f| {
                f.bash_bashrc.insert_str(0, "umask 027\n");
                extra(f, "zz.sh", "umask 022\n");
            },
            lines("022", "022", unset),
        );
        check(
            &|f| {
                f.root_bashrc += "umask 077\n";
                f.root_profile = "# nothing\n".to_string();
            },
            lines("unset", "unset", unset),
        );
        // Debian lists the files with run-parts, which skips a name with a +.
        let plus = if distribution == "debian-13" {
            "unset"
        } else {
            "077"
        };
        check(
            &|f| extra(f, "a+b.sh", "umask 077\n"),
            lines(plus, plus, unset),
        );
        check(
            &|f| extra(f, "a.b.sh", "umask 077\n"),
            lines("077", "077", unset),
        );
    }
}

// --- sudoers -------------------------------------------------------------------------------

const SUDO_MACHINES: [&str; 2] = ["debian", "ubuntu"];
const SUDO_FORM: ParseError = ParseError("cvtsudoers printed a line of an unexpected form");
const SHA224: &str = "sha224:0GomF8mNN3wlDt1HD9XldjJ3SNgpFdbjO1+NsQ==";
const SHA256: &str = "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

fn sudo_defaults(text: &str) -> Result<String, ParseError> {
    let value = sudoers::defaults(text);
    if let Ok(value) = &value {
        assert!(ValueForm::SudoDefaults.check(value), "{text:?}: {value:?}");
    }
    value
}

/// The rules of an output without aliases, so its plain and its expanded text are the same.
fn sudo_rules(text: &str) -> Result<String, ParseError> {
    let value = sudoers::rules(text, text, &[]);
    if let Ok(value) = &value {
        assert!(ValueForm::SudoRules.check(value), "{text:?}: {value:?}");
    }
    value
}

/// Fields 2 to 5 of each line of a rule set of the main file.
fn sudo_fields(text: &str) -> Vec<String> {
    sudo_rules(text)
        .unwrap_or_else(|e| panic!("{text:?}: {e}"))
        .lines()
        .map(|l| l.strip_prefix("/etc/sudoers ").unwrap().to_string())
        .collect()
}

/// Field 5 of each line of the rule `guest ALL = <commands>`.
fn sudo_commands(commands: &str) -> Vec<String> {
    sudo_fields(&format!("guest ALL = {commands}"))
        .iter()
        .map(|l| l.rsplit(' ').next().unwrap().to_string())
        .collect()
}

fn sudo_drop_ins(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(name, text)| (name.to_string(), text.to_string()))
        .collect()
}

#[test]
fn sudoers_clean_machines() {
    for distribution in SUDO_MACHINES {
        let text = fixture("sudoers", &format!("{distribution}-clean.cvtsudoers"));
        assert_eq!(
            sudo_defaults(&text).unwrap(),
            "env_reset - all\nmail_badpass - all\nsecure_path set all\nuse_pty - all"
        );
        let own = fixture("sudoers", &format!("{distribution}-edge.seawall"));
        let value = sudoers::rules(&text, &text, &sudo_drop_ins(&[("seawall", &own)])).unwrap();
        let want = if distribution == "debian" {
            "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers %sudo ALL:ALL - ALL"
        } else {
            "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers %admin ALL - ALL\n/etc/sudoers %sudo ALL:ALL - ALL"
        };
        assert_eq!(value, want);
        assert!(ValueForm::SudoRules.check(&value));
    }
}

#[test]
fn sudoers_edge_machines() {
    for distribution in SUDO_MACHINES {
        let part = |name: &str| fixture("sudoers", &format!("{distribution}-edge.{name}"));
        let defaults = sudo_defaults(&part("plain")).unwrap();
        assert_eq!(
            defaults,
            "!authenticate - command\n!authenticate - user\n!logfile - user\n!requiretty - user\n!use_pty - all\nbadpass_message set all\nenv_check set user\nenv_keep set runas\nenv_reset - all\nlog_output - command\nlogfile /var/log/a\\040b.log host\nlogfile /x\\040y user\nmail_badpass - all\npasswd_tries set command\nsecure_path set all\ntimestamp_timeout -1 all\ntimestamp_timeout 60 user\numask set user"
        );
        let files = sudo_drop_ins(&[("10-a", &part("10-a")), ("seawall", &part("seawall"))]);
        let rules = sudoers::rules(&part("plain"), &part("expanded"), &files).unwrap();
        assert!(ValueForm::SudoRules.check(&rules), "{rules}");
        let (main, drop_in) = rules.split_at(rules.find("/etc/sudoers.d/").unwrap());
        let admin = if distribution == "debian" {
            ""
        } else {
            "/etc/sudoers %admin ALL - ALL\n"
        };
        assert_eq!(
            main,
            format!("/etc/sudoers root ALL:ALL - ALL\n{admin}/etc/sudoers %sudo ALL:ALL - ALL\n")
        );
        let want = [
            "guest,%ops root,daemon NOPASSWD /bin/sh",
            "guest,%ops root,daemon NOPASSWD /usr/bin/bash",
            "guest,%ops root,daemon PASSWD /bin/ls",
            "guest,%ops root,daemon PASSWD !/bin/su",
            "guest ALL NOPASSWD ALL",
            "guest - - /bin/cat",
            "guest - NOEXEC,SETENV /bin/tac",
            "#1001 - - sudoedit",
            "#1001 - - /bin/ls",
            "#1001 - - list",
            "dom\\040user - - /usr/bin/a\\040b",
            "dom\\040user - - ^/usr/bin/(x|y)\\040z$",
            "dom\\040user - - /usr/bin/m",
            "!guest,+ng,%#33,%:nug :adm - /bin/date",
            "!guest,+ng,%#33,%:nug :adm - ALL",
        ]
        .map(|line| format!("/etc/sudoers.d/10-a {line}"));
        assert_eq!(drop_in, want.join("\n"));
        for value in [&defaults, &rules] {
            assert!(!value.contains(TOKEN), "{value}");
        }
    }
}

/// The fake secrets are in the fixtures, and an output cut at any line gives a value or an error
/// without one.
#[test]
fn sudoers_values_and_errors_hold_no_secret() {
    for distribution in SUDO_MACHINES {
        let text = fixture("sudoers", &format!("{distribution}-edge.plain"));
        for n in 1..=4 {
            assert!(text.contains(&format!("{TOKEN}-{n}")), "{n}");
        }
        for (i, _) in text.match_indices('\n') {
            for result in [sudo_defaults(&text[..i]), sudo_rules(&text[..i])] {
                match result {
                    Ok(value) => assert!(!value.contains(TOKEN), "{value}"),
                    Err(e) => assert_eq!(e, SUDO_FORM),
                }
            }
        }
    }
}

#[test]
fn sudoers_folded_lines() {
    assert_eq!(
        sudo_defaults("Defaults\\\n    logfile=\"/var/log/a\\\n    b\", use_pty").unwrap(),
        "logfile /var/log/a\\040b all\nuse_pty - all"
    );
    // A value that ends in a backslash at the end of its line is not folded.
    assert_eq!(
        sudo_defaults("Defaults logfile=/x\\\nDefaults use_pty\n").unwrap(),
        "logfile /x\\134 all\nuse_pty - all"
    );
    assert_eq!(
        sudo_fields("guest ALL =\\\n    NOPASSWD: /usr/bin/a\\\\\n    b,\\\n    /c x\\\n    y"),
        ["guest - NOPASSWD /usr/bin/a\\040b", "guest - NOPASSWD /c"]
    );
}

#[test]
fn sudoers_the_last_global_setting_wins() {
    let cases = [
        ("", "none"),
        ("Defaults use_pty\nDefaults !use_pty", "!use_pty - all"),
        ("Defaults !use_pty\nDefaults use_pty", "use_pty - all"),
        (
            "Defaults logfile=/a, !logfile, logfile=/b",
            "logfile /b all",
        ),
        // Scoped entries bind different lists, so each stays, once.
        (
            "Defaults:guest use_pty\nDefaults:bob !use_pty\nDefaults:carol use_pty\nDefaults !use_pty",
            "!use_pty - all\n!use_pty - user\nuse_pty - user",
        ),
        (
            "Defaults@h1, !h2 use_pty\nDefaults>root use_pty\nDefaults!SH, /bin/a\\ b use_pty\nDefaults:\"a b\", !%g, %:n, #1 use_pty",
            "use_pty - command\nuse_pty - host\nuse_pty - runas\nuse_pty - user",
        ),
        // Only the values of two names are printed.
        (
            "Defaults passprompt=\"x, y=z\", lecture_file=/x\\\"y, env_keep+=\"A B\", env_check-=X, logfile=/x\\,y",
            "env_check set all\nenv_keep set all\nlecture_file set all\nlogfile /x,y all\npassprompt set all",
        ),
    ];
    for (text, want) in cases {
        assert_eq!(sudo_defaults(text).as_deref(), Ok(want), "{text:?}");
    }
}

#[test]
fn sudoers_command_bindings_hold_patterns() {
    for binding in [
        "^/bin/(a |b,)$",
        "/bin/x, ^/bin/(a |b,)$, !^/c !x$",
        "^/bin/a\\$, b$",
        "ALL",
        "sudoedit",
        "list",
        "SH, !/bin/x",
    ] {
        assert_eq!(
            sudo_defaults(&format!("Defaults!{binding} use_pty, !log_output")).unwrap(),
            "!log_output - command\nuse_pty - command",
            "{binding}"
        );
    }
}

#[test]
fn sudoers_timestamp_timeout_is_a_whole_number() {
    for (value, want) in [
        ("2.5", "3"),
        ("15.5", "16"),
        ("15.0", "15"),
        ("-0.5", "-1"),
        ("-1.5", "-2"),
        (".5", "1"),
        ("5.", "5"),
        ("0.0", "0"),
        ("-0.0", "0"),
        ("-1", "-1"),
        ("+3", "3"),
        ("015", "15"),
        ("9223372036854775807", "9223372036854775807"),
        ("9223372036854775807.1", "set"),
        ("99999999999999999999", "set"),
        ("1e3", "set"),
        ("0x10", "set"),
        ("abc", "set"),
        (".", "set"),
        ("-", "set"),
        ("--1", "set"),
        ("1.2.3", "set"),
    ] {
        assert_eq!(
            sudo_defaults(&format!("Defaults timestamp_timeout={value}")).unwrap(),
            format!("timestamp_timeout {want} all"),
            "{value}"
        );
    }
}

#[test]
fn sudoers_run_as_and_tags_carry_over() {
    let cases: [(&str, &[&str]); 9] = [
        (
            "(root) /a, /b, (daemon) NOPASSWD: /c, /d, (root) PASSWD: /e",
            &[
                "root - /a",
                "root - /b",
                "daemon NOPASSWD /c",
                "daemon NOPASSWD /d",
                "root PASSWD /e",
            ],
        ),
        // Both start again after a colon.
        (
            "(root) NOEXEC: NOPASSWD: /a, EXEC: /b : ALL = /c",
            &["root NOEXEC,NOPASSWD /a", "root EXEC,NOPASSWD /b", "- - /c"],
        ),
        (
            "() /a, /b, (root) /c, () /d",
            &["() - /a", "() - /b", "root - /c", "() - /d"],
        ),
        ("( : adm) /a", &[":adm - /a"]),
        (
            "(%!sudo, !bob : adm, !#12) /a",
            &["%!sudo,!bob:adm,!#12 - /a"],
        ),
        (
            "(A\\,b, \"c (d)\" : \"g )\") /a",
            &["A\\054b,c\\040\\050d\\051:g\\040\\051 - /a"],
        ),
        // A parenthesis and a colon of a name are not those of the part.
        (
            "(a\\:b, %:nug, q)r : g)) ALL",
            &["a\\072b,%\\072nug,q\\051r:g\\051 - ALL"],
        ),
        ("(%:nug, x)) ALL", &["%\\072nug,x\\051 - ALL"]),
        (
            "APPARMOR_PROFILE=p CHROOT=/a CWD=* NOTAFTER=20300101000000Z INTERCEPT: LOG_INPUT: NOLOG_OUTPUT: MAIL: NOFOLLOW: /a, NOINTERCEPT: /b",
            &[
                "- NOFOLLOW,INTERCEPT,LOG_INPUT,NOLOG_OUTPUT,MAIL /a",
                "- NOFOLLOW,NOINTERCEPT,LOG_INPUT,NOLOG_OUTPUT,MAIL /b",
            ],
        ),
    ];
    for (commands, want) in cases {
        let got = sudo_fields(&format!("guest ALL = {commands}"));
        let want: Vec<String> = want.iter().map(|l| format!("guest {l}")).collect();
        assert_eq!(got, want, "{commands}");
    }
}

#[test]
fn sudoers_commands() {
    let cases: [(String, &[&str]); 21] = [
        (
            "ALL, sudoedit, /bin/, /usr/bin/*, /bin/[a-c]x, sudoedit /e t c, list".into(),
            &[
                "ALL",
                "/bin/",
                "/usr/bin/*",
                "/bin/[a-c]x",
                "sudoedit",
                "list",
            ],
        ),
        ("UNDEFC, /bin/ls".into(), &["UNDEFC", "/bin/ls"]),
        ("!UNDEFC, /bin/ls".into(), &["!UNDEFC", "/bin/ls"]),
        // The last of identical lines stays.
        ("ALL, !ALL, ALL".into(), &["!ALL", "ALL"]),
        // Digests.
        (
            format!("{SHA224}, {SHA256} /bin/ls, !/bin/x"),
            &["/bin/ls", "!/bin/x"],
        ),
        (format!("{SHA224} !/a, !/b"), &["!/a", "!/b"]),
        (format!("{SHA256} ALL"), &["ALL"]),
        // Arguments and escapes.
        (
            "/usr/bin/m a\\:b\\=c \"x\\, y\", /b".into(),
            &["/usr/bin/m", "/b"],
        ),
        ("/bin/a\\,b, /b".into(), &["/bin/a,b", "/b"]),
        ("/bin/a \"\", /é".into(), &["/bin/a", "/\\303\\251"]),
        // Patterns.
        (
            "^/usr/bin/(a|b)[ ,:]$ ^x y$, /b : h2 = /c".into(),
            &["^/usr/bin/(a|b)[\\040,:]$", "/b", "/c"],
        ),
        (
            "/usr/bin/m ^-n[0-9]{1,3}$, /b".into(),
            &["/usr/bin/m", "/b"],
        ),
        (
            "^/bin/a\\$, b$, /c".into(),
            &["^/bin/a\\134$,\\040b$", "/c"],
        ),
        (
            "^/bin/a\\\\\\$, b$, /c".into(),
            &["^/bin/a\\134\\134\\134$,\\040b$", "/c"],
        ),
        ("^/bin/(a$ |b)$, /c".into(), &["^/bin/(a$", "/c"]),
        (
            "^/bin/(a$ |b, /c)$, /d".into(),
            &["^/bin/(a$", "/c)$", "/d"],
        ),
        ("/bin/x ^a\\$, b$, /c".into(), &["/bin/x", "/c"]),
        ("/bin/x a ^b, /c$, /d".into(), &["/bin/x", "/c$", "/d"]),
        ("/bin/x a ^b c$, /d".into(), &["/bin/x", "/d"]),
        ("sudoedit ^/a, b$, /d".into(), &["sudoedit", "/d"]),
        // An argument that ends in a backslash, before the next part.
        ("/bin/x a\\ : h2 = /b".into(), &["/bin/x", "/b"]),
    ];
    for (commands, want) in cases {
        assert_eq!(sudo_commands(&commands), want, "{commands}");
    }
}

#[test]
fn sudoers_members() {
    for (users, want) in [
        ("DOM\\user, bob", "DOM\\134user,bob"),
        ("a\\ h0, bob", "a\\134"),
        ("x\\\\y", "x\\134\\134y"),
        ("a\\\\,b", "a\\134\\054b"),
        ("a\\,, bob", "a\\054,bob"),
        ("a\\:b, c\\=d, e\\#f, g\\\"h", "a:b,c=d,e#f,g\"h"),
        ("\"a, bob\"", "a\\054\\040bob"),
        ("\"a \\, b\"", "a\\040\\134\\054\\040b"),
        ("\"a \\\"q\"", "a\\040\"q"),
        (
            "!guest, +ng, %#33, %:nug, #1001",
            "!guest,+ng,%#33,%:nug,#1001",
        ),
        (
            "%!sudo, !bob, %:!nu, !+ng, !#12, !\"%two words\"",
            "%!sudo,!bob,%:!nu,!+ng,!#12,!%two\\040words",
        ),
        ("gué", "gu\\303\\251"),
        ("UNDEF", "UNDEF"),
    ] {
        // The second case has its host list in the text.
        let text = if users.contains(" h0") {
            format!("{users} = ALL")
        } else {
            format!("{users} fe80\\:\\:1, DOM\\h, !h2 = ALL")
        };
        assert_eq!(sudo_fields(&text), [format!("{want} - - ALL")], "{users}");
    }
}

/// A form that the parser does not know is an error in both facts, never a skipped line.
#[test]
fn sudoers_unknown_forms_are_errors() {
    let good = "guest ALL = ALL";
    assert!(sudo_rules(good).is_ok());
    for bad in [
        // Rules.
        "guest",
        "guest ALL",
        "guest ALL =",
        "guest ALL = ",
        "guest = ALL",
        "guest ALL  = ALL",
        "guest ALL = ALL,",
        "guest ALL = ALL,/b",
        "guest ALL = ALL x",
        "guest ALL = ALL : ",
        "guest ALL = ALL : h2",
        "guest,bob ALL = ALL",
        "! ALL = ALL",
        "\"\" ALL = ALL",
        "\"a b ALL = ALL",
        "\"a b\"c ALL = ALL",
        "a\"b ALL = ALL",
        "a:b ALL = ALL",
        "a=b ALL = ALL",
        // A name that ends in a backslash and a separator, or a name that ends in a comma.
        "a\\, bob ALL = ALL",
        "\"a b\\\", \"c d\" ALL = ALL",
        // Run-as.
        "guest ALL = (root /a",
        "guest ALL = (root)/a",
        "guest ALL = (root : ) /a",
        "guest ALL = ( : ) /a",
        "guest ALL = (a : b : c) /a",
        "guest ALL = (\"a b\" /a",
        // Tags, options and digests.
        "guest ALL = NOTATAG: ALL",
        "guest ALL = NOPASSWD:ALL",
        "guest ALL = NOPASSWD: ",
        "guest ALL = NOTANOPTION=x ALL",
        "guest ALL = CWD=/a b /x",
        "guest ALL = sha224: /a",
        "guest ALL = sha224:x=",
        "guest ALL = sha224:x=, /a",
        "guest ALL = !sha224:x= /a",
        // Commands.
        "guest ALL = undefc",
        "guest ALL = bin/ls",
        "guest ALL = !!/a",
        "guest ALL = /a:b",
        "guest ALL = /a\\xb",
        "guest ALL = /a\\",
        "guest ALL = /a b:c",
        "guest ALL = /a b,c",
        "guest ALL = /a : b",
        // An argument that ends in a backslash can hide the next command.
        "guest ALL = /bin/x a\\, /b",
        "guest ALL = /bin/x \\, NOPASSWD: ALL",
        "guest ALL = /bin/x a\\, (root) /b",
        "guest ALL = /bin/x a\\, !/b",
        "guest ALL = /bin/x a\\, ^/b$",
        "guest ALL = /bin/x a\\, sudoedit",
        "guest ALL = /bin/x a\\, sha224:x= /b",
        // Patterns.
        "guest ALL = ^/bin/a\\\\$, /c$, /d",
        "guest ALL = ^/bin/a",
        "guest ALL = ^/bin/(a$|b)$",
        "guest ALL = /bin/x ^abc, /d",
        "guest ALL = /bin/x ^b c$ d, /e",
        // Settings.
        "Defaults",
        "Defaults ",
        "Defaults use_pty,",
        "Defaults use_pty !x",
        "Defaults Use_pty",
        "Defaults !logfile=/x",
        "Defaults logfile=",
        "Defaults logfile=\"\"",
        "Defaults logfile=\"/x",
        "Defaults logfile=/a b",
        "Defaults logfile=/x\\, use_pty",
        "Defaults:guest",
        "Defaults:guest,bob use_pty",
        "Defaults!/usr/bin/foo --password=x use_pty",
        "Defaults!sha224:x= /a use_pty",
        "Defaults!^/c use_pty",
        // Users with the name of a keyword print as another statement.
        "Defaults ALL = ALL",
        "Defaults web1 = ALL",
        "Defaults@x ALL = ALL",
    ] {
        let text = format!("{good}\n\n{bad}\n");
        assert_eq!(sudo_rules(&text), Err(SUDO_FORM), "{bad:?}");
        assert_eq!(sudo_defaults(&text), Err(SUDO_FORM), "{bad:?}");
    }
}

#[test]
fn sudoers_plain_and_expanded_rules_must_pair() {
    let count =
        ParseError("the plain and the expanded output of cvtsudoers differ in their statements");
    let one = "guest ALL = ALL\n";
    let two = "guest ALL = ALL\n\nbob ALL = ALL\n";
    assert_eq!(sudoers::rules(one, two, &[]), Err(count));
    assert_eq!(sudoers::rules(two, one, &[]), Err(count));
    // With -e no alias definition is printed, so the line is the rule of a user of that name, which
    // the plain output cannot show.
    let alias = "User_Alias H1 = ALL\n";
    assert_eq!(sudoers::rules(alias, alias, &[]), Err(count));
    assert_eq!(sudoers::rules("", "", &[]).as_deref(), Ok("none"));
    // With -e the user of the alias A prints like a setting, and the rule of a user with the name of
    // a keyword is there, so the number of rules is the same.
    assert_eq!(
        sudoers::rules(
            "User_Alias A = \"Defaults\"\n\nA ALL = ALL\n\nUser_Alias H1 = ALL\n",
            "Defaults ALL = ALL\n\nUser_Alias H1 = ALL\n",
            &[]
        ),
        Err(count)
    );
    // With -e the arguments of a command alias show in a binding.
    assert_eq!(
        sudoers::rules(
            "Defaults!SH use_pty\nCmnd_Alias SH = /bin/sh a b\n\nguest ALL = SH\n",
            "Defaults!/bin/sh a b use_pty\n\nguest ALL = /bin/sh a b\n",
            &[]
        )
        .as_deref(),
        Ok("/etc/sudoers guest - - /bin/sh")
    );
}

#[test]
fn sudoers_the_file_of_a_rule() {
    let x = "guest ALL = /x\n";
    let y = "guest ALL = /y\n";
    let installed = installed_sudoers();
    let own = installed.split_inclusive('\n').next().unwrap();
    let merged = format!("{x}\n{y}\n{x}\n{own}\n{own}");
    let rules = |files: &[(&str, &str)]| {
        let value = sudoers::rules(&merged, &merged, &sudo_drop_ins(files)).unwrap();
        assert!(ValueForm::SudoRules.check(&value), "{value}");
        value
    };
    let helper = "seawall-read root NOPASSWD /usr/local/sbin/seawall-helper";
    // Equal texts in two files are two lines, and Seawall's rule in another file shows.
    assert_eq!(
        rules(&[("a b", x), ("b", own), ("c", x), ("seawall", own)]),
        format!(
            "/etc/sudoers.d/a\\040b guest - - /x\n/etc/sudoers guest - - /y\n/etc/sudoers.d/c guest - - /x\n/etc/sudoers.d/b {helper}"
        )
    );
    // Without a claim, a rule is of the main file. A rule that is gone claims none.
    assert_eq!(
        rules(&[("gone", "guest ALL = /z\n")]),
        format!("/etc/sudoers guest - - /y\n/etc/sudoers guest - - /x\n/etc/sudoers {helper}")
    );
    assert_eq!(
        sudoers::rules(x, x, &sudo_drop_ins(&[("bad", "guest\n")])),
        Err(SUDO_FORM)
    );
}

/// The rules of `helper/sudoers.d/seawall`, each on a line in the form that `cvtsudoers` prints.
fn installed_sudoers() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../helper/sudoers.d/seawall"
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| format!("{}\n", l.replacen(" ALL=(root) ", " ALL = (root) ", 1)))
        .collect()
}

/// Seawall's drop-in hides only the rules that Seawall installs.
#[test]
fn sudoers_the_drop_in_of_seawall() {
    let installed = installed_sudoers();
    let rules = |seawall: &str| {
        let value =
            sudoers::rules(seawall, seawall, &sudo_drop_ins(&[("seawall", seawall)])).unwrap();
        assert!(ValueForm::SudoRules.check(&value), "{value}");
        value
    };
    assert_eq!(installed.lines().count(), 2);
    assert_eq!(rules(&installed), "none");
    let [read, write] = installed.lines().collect::<Vec<_>>()[..] else {
        panic!("{installed}");
    };
    let helper = "NOPASSWD /usr/local/sbin/seawall-helper";
    for (other, want) in [
        // An added rule.
        (
            "guest ALL = (ALL) NOPASSWD: ALL".to_string(),
            "guest ALL NOPASSWD ALL".to_string(),
        ),
        // Changed copies of an installed rule: a wider command, another user, another run-as, one
        // command less.
        (
            read.replace("inspect *", "*"),
            format!("seawall-read root {helper}"),
        ),
        (
            read.replace("seawall-read", "guest"),
            format!("guest root {helper}"),
        ),
        (
            write.replace("(root)", "(ALL)"),
            format!("seawall-write ALL {helper}"),
        ),
        (
            write.replace(
                ", /usr/local/sbin/seawall-helper inspect helper_checksum",
                "",
            ),
            format!("seawall-write root {helper}"),
        ),
    ] {
        assert!(!installed.contains(&format!("{other}\n")), "{other}");
        let want = format!("/etc/sudoers.d/seawall {want}");
        assert_eq!(rules(&format!("{installed}{other}\n")), want, "{other}");
        assert_eq!(rules(&format!("{other}\n{installed}")), want, "{other}");
    }
}

/// The recorded output of machines whose `/etc/sudoers.d/seawall` holds the installed rules, a rule
/// for `guest`, a changed copy of a rule and an `@include` of a file with a rule for `%ops`.
#[test]
fn sudoers_a_changed_drop_in_of_seawall() {
    for distribution in SUDO_MACHINES {
        let part = |name: &str| fixture("sudoers", &format!("{distribution}-own.{name}"));
        let plain = part("plain");
        let files = sudo_drop_ins(&[("seawall", &part("seawall"))]);
        let value = sudoers::rules(&plain, &plain, &files).unwrap();
        assert!(ValueForm::SudoRules.check(&value), "{value}");
        let lines: Vec<&str> = value.lines().filter(|l| l.contains(".d/")).collect();
        assert_eq!(
            lines,
            [
                "/etc/sudoers.d/seawall guest ALL NOPASSWD ALL",
                "/etc/sudoers.d/seawall seawall-write root NOPASSWD /usr/local/sbin/seawall-helper",
                "/etc/sudoers.d/seawall %ops ALL - ALL",
            ]
        );
        assert!(!value.contains("/etc/sudoers seawall-"), "{value}");
    }
}

#[test]
fn sudo_value_forms() {
    let check = |form: ValueForm, good: &[&str], bad: &[&str]| {
        for value in good {
            assert!(form.check(value), "{form:?} {value:?}");
        }
        for value in bad {
            assert!(!form.check(value), "{form:?} {value:?}");
        }
    };
    check(
        ValueForm::SudoDefaults,
        &[
            "none",
            "!use_pty - all",
            "logfile /a\\040b,c all",
            "timestamp_timeout -1 user",
            "timestamp_timeout - all",
            "timestamp_timeout set all",
            "env_keep set runas\nuse_pty - all\nuse_pty - user",
        ],
        &[
            "",
            "use_pty -",
            "use_pty - all\n",
            "use_pty  all",
            "use_pty - global",
            "Use_pty - all",
            "! - all",
            "!use_pty set all",
            "env_keep TOKEN all",
            "logfile /a\\101 all",
            "logfile /a\\054b all",
            "logfile /a\\04 all",
            "logfile /a\\400 all",
            "timestamp_timeout 2.5 all",
            "timestamp_timeout +3 all",
            "timestamp_timeout 015 all",
            "use_pty - all\nuse_pty - all",
            "use_pty - all\nenv_reset - all",
            "none\nuse_pty - all",
        ],
    );
    let main = |rest: &str| format!("/etc/sudoers {rest}");
    for good in [
        "root ALL:ALL - ALL",
        "guest () NOPASSWD UNDEFC",
        "%sudo,!bob - NOEXEC,NOPASSWD !/bin/a\\040b",
        "a\\054b c\\054d - /a,b",
        "guest :adm - ^/bin/(a|b)$",
        "guest a\\072b,!c:d,e SETENV sudoedit",
    ] {
        check(ValueForm::SudoRules, &[&main(good)], &[]);
    }
    for bad in [
        "root ALL:ALL - ",
        "root ALL:ALL ALL",
        "root ALL:ALL - ALL x",
        "root  - ALL",
        "root ( - ALL",
        "root a(b - ALL",
        "root a:b:c - ALL",
        "root a: - ALL",
        "root,,bob - - ALL",
        "root - NOPASSWD,NOEXEC ALL",
        "root - PASSWD,NOPASSWD ALL",
        "root - !authenticate ALL",
        "root - - undefc",
        "root - - bin/ls",
        "root - - ^/bin/ls",
        "root - - /a\\054b",
        "a\\072b - - ALL",
        "root a\\054b:c\\073d - ALL",
        "root - - !!ALL",
    ] {
        check(ValueForm::SudoRules, &[], &[&main(bad)]);
    }
    check(
        ValueForm::SudoRules,
        &[
            "none",
            "/etc/sudoers.d/10-a root - - ALL\n/etc/sudoers root - - ALL",
            "/etc/sudoers.d/seawall root - - ALL",
        ],
        &[
            "",
            "/etc/sudoers root - - ALL\n",
            "/etc/sudoers root - - ALL\n/etc/sudoers root - - ALL",
            "/etc/sudoers.d/a.b root - - ALL",
            "/etc/sudoers.d/a~ root - - ALL",
            "/etc/sudoers.d/a/b root - - ALL",
            "/etc/sudoers.d/ root - - ALL",
            "/etc/other root - - ALL",
        ],
    );
    for (number, word, want) in [
        (0, "ALL", false),
        (3, "()", true),
        (3, "", false),
        (3, "(", false),
        (5, "UNDEFC", true),
        (5, "undefc", false),
        (6, "ALL", false),
    ] {
        assert_eq!(
            ValueForm::SudoRules.check_field(number, word),
            want,
            "{number} {word:?}"
        );
    }
    assert!(!ValueForm::SudoDefaults.check_field(4, "all"));
}

// --- package_versions ----------------------------------------------------------------------------

/// The value from a status file and no journal.
fn packages(status: &str) -> Result<String, ParseError> {
    package_versions(status, &[])
}

/// An entry of the status file: `aa` 1 on amd64, installed, with these fields changed or added. An
/// empty value leaves the field out.
fn package_entry(changes: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("Package", "aa"),
        ("Status", "install ok installed"),
        ("Architecture", "amd64"),
        ("Version", "1"),
    ];
    for (name, value) in changes {
        match fields.iter_mut().find(|(n, _)| n == name) {
            Some(field) => field.1 = value,
            None => fields.push((name, value)),
        }
    }
    let lines: String = fields
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("{name}: {value}\n"))
        .collect();
    lines + "\n"
}

/// The recorded files of dpkg's journal of a release, in their order.
fn recorded_journal(release: &str) -> Vec<String> {
    fixture_names("dpkg_status", &format!("{release}.updates."))
        .iter()
        .map(|name| fixture("dpkg_status", name))
        .collect()
}

/// The expected lines are the fields that `dpkg-query` printed on the machine of the fixture.
#[test]
fn package_versions_of_the_releases() {
    for (release, want) in [
        (
            "debian-12",
            [
                "bsdutils arm64 1:2.38.1-5+deb12u4 util-linux 2.38.1-5+deb12u4 installed",
                "dpkg arm64 1.21.23 dpkg 1.21.23 installed",
                "gcc-12-base arm64 12.2.0-14+deb12u1 gcc-12 12.2.0-14+deb12u1 installed",
                "linux-image-6.1.0-59-arm64 arm64 6.1.195-1 linux-signed-arm64 6.1.195+1 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
        (
            "debian-13",
            [
                "bsdutils arm64 1:2.41.5-0+deb13u1 util-linux 2.41.5-0+deb13u1 installed",
                "dpkg arm64 1.22.22 dpkg 1.22.22 installed",
                "gcc-14-base arm64 14.2.0-19 gcc-14 14.2.0-19 installed",
                "linux-image-6.12.122+deb13-arm64 arm64 6.12.122-1 linux-signed-arm64 6.12.122+1 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
        (
            "ubuntu-22.04",
            [
                "bsdutils arm64 1:2.37.2-4ubuntu3.6 util-linux 2.37.2-4ubuntu3.6 installed",
                "dpkg arm64 1.21.1ubuntu2.6 dpkg 1.21.1ubuntu2.6 installed",
                "gcc-12-base arm64 12.3.0-1ubuntu1~22.04.5 gcc-12 12.3.0-1ubuntu1~22.04.5 installed",
                "linux-image-5.15.0-217-generic arm64 5.15.0-217.227 linux-signed 5.15.0-217.227 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
        (
            "ubuntu-24.04",
            [
                "bsdutils arm64 1:2.39.3-9ubuntu6.7 util-linux 2.39.3-9ubuntu6.7 installed",
                "dpkg arm64 1.22.6ubuntu6.6 dpkg 1.22.6ubuntu6.6 installed",
                "gcc-14-base arm64 14.2.0-4ubuntu2~24.04.2 gcc-14 14.2.0-4ubuntu2~24.04.2 installed",
                "linux-image-6.8.0-163-generic arm64 6.8.0-163.163 linux-signed 6.8.0-163.163 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
    ] {
        let value = packages(&fixture("dpkg_status", &format!("{release}.status"))).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{release}");
        assert!(Fact::PackageVersions.can_print(&value), "{release}");
    }
}

#[test]
fn package_versions_reads_an_entry() {
    for (changes, want) in [
        (&[][..], "aa amd64 1 aa 1 installed"),
        // The third word of the status is the state.
        (
            &[("Status", "hold ok installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (
            &[("Status", "deinstall ok installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (
            &[("Status", "install ok unpacked")],
            "aa amd64 1 aa 1 unpacked",
        ),
        (
            &[("Status", "install reinstreq half-installed")],
            "aa amd64 1 aa 1 half-installed",
        ),
        (
            &[("Status", "install ok half-configured")],
            "aa amd64 1 aa 1 half-configured",
        ),
        // dpkg refuses the two trigger states without the field of their triggers.
        (
            &[("Status", "install ok triggers-awaited")],
            "aa amd64 1 aa 1 triggers-awaited",
        ),
        (
            &[("Status", "install ok triggers-pending")],
            "aa amd64 1 aa 1 triggers-pending",
        ),
        // dpkg refuses these too. The parser does not check the first two words of the status, the
        // value of `Multi-Arch`, or the epoch and revision of a version.
        (
            &[("Status", "bogus ok installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (
            &[("Status", "install bogus installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (&[("Multi-Arch", "bogus")], "aa amd64 1 aa 1 installed"),
        (&[("Version", "x:1")], "aa amd64 x:1 aa x:1 installed"),
        (&[("Version", "1-")], "aa amd64 1- aa 1- installed"),
        // Names and states have no case.
        (
            &[("Package", "Aa_X"), ("Status", "Install OK Installed")],
            "aa_x amd64 1 aa_x 1 installed",
        ),
        // Only a half-installed package can have no version.
        (
            &[("Status", "install ok half-installed"), ("Version", "")],
            "aa amd64 - aa - half-installed",
        ),
        (&[("Architecture", "")], "aa - 1 aa 1 installed"),
        // The source, and its version.
        (&[("Source", " ")], "aa amd64 1 aa 1 installed"),
        (&[("Source", "ss")], "aa amd64 1 ss 1 installed"),
        (&[("Source", "ss   (4)")], "aa amd64 1 ss 4 installed"),
        (
            &[("Source", "ss\t(4)")],
            "aa amd64 1 ss\\011(4) 4 installed",
        ),
        (&[("Source", "(4)")], "aa amd64 1 (4) 4 installed"),
        (&[("Source", "ss(4)")], "aa amd64 1 ss(4) 4 installed"),
        (&[("Source", "ss (4")], "aa amd64 1 ss 4 installed"),
        (&[("Source", "ss (4) x")], "aa amd64 1 ss 4 installed"),
        (&[("Source", "ss 4")], "aa amd64 1 ss 1 installed"),
        (&[("Source", "ss 4 (5)")], "aa amd64 1 ss 5 installed"),
        (&[("Source", "ss ( 4 )")], "aa amd64 1 ss 4 installed"),
        // Another byte than a printable one has an escape.
        (
            &[("Version", "1\u{e9}\\")],
            "aa amd64 1\\303\\251\\134 aa 1\\303\\251\\134 installed",
        ),
    ] {
        let value = packages(&package_entry(changes)).unwrap();
        assert_eq!(value, want, "{changes:?}");
        assert!(Fact::PackageVersions.can_print(&value), "{value}");
    }
    let forms = "\n \nPACKAGE : aa\nstatus:install ok installed\nVersion:\t1 \nConffiles:\n /etc/a 0\n\
                 Architecture:\n amd64\nVersion-Extra: x\n\n\n";
    assert_eq!(packages(forms).unwrap(), "aa amd64 1 aa 1 installed");
}

/// The lines are sorted by the bytes of the name and then of the architecture. A package with no
/// program on disk has none.
#[test]
fn package_versions_lists_the_installed_packages() {
    let entry =
        |name: &str, more: &[(&str, &str)]| package_entry(&[&[("Package", name)], more].concat());
    let same = ("Multi-Arch", "same");
    let status = [
        entry("b", &[same, ("Architecture", "arm64")]),
        entry("b", &[same, ("Architecture", "amd64"), ("Version", "2")]),
        entry("a.b", &[]),
        entry("a-b", &[]),
        entry("gone", &[("Status", "deinstall ok config-files")]),
        entry(
            "never",
            &[("Status", "unknown ok not-installed"), ("Version", "")],
        ),
        entry("a", &[]),
        // An entry with no program on disk may stand next to an installed one.
        entry(
            "a",
            &[
                ("Status", "unknown ok not-installed"),
                ("Architecture", "arm64"),
            ],
        ),
    ]
    .concat();
    let value = packages(&status).unwrap();
    assert_eq!(
        value.split('\n').collect::<Vec<_>>(),
        [
            "a amd64 1 a 1 installed",
            "a-b amd64 1 a-b 1 installed",
            "a.b amd64 1 a.b 1 installed",
            "b amd64 2 b 2 installed",
            "b arm64 1 b 1 installed",
        ]
    );
    assert!(Fact::PackageVersions.can_print(&value));
}

#[test]
fn package_versions_refuses_what_dpkg_refuses() {
    let line = "a line of the package status has an unexpected form";
    let name = "an entry of the package status has no package name or one that dpkg refuses";
    let status = "an entry of the package status has no status or an unknown one";
    let version = "an entry of the package status has no version or one that dpkg refuses";
    let field = "an entry of the package status repeats a field";
    let package = "the package status repeats a package";
    let none = "the package status names no installed package";
    let entry = package_entry;
    let good = entry(&[]);
    let with = |line: &str| format!("{line}\n{good}");
    let other = ("Architecture", "arm64");
    let same = ("Multi-Arch", "same");
    let config = ("Status", "deinstall ok config-files");
    for (text, want) in [
        (String::new(), none),
        ("\n\n".to_string(), none),
        (entry(&[config]), none),
        (with("no colon"), line),
        (with(": no name"), line),
        (with("two words: x"), line),
        (with("#padding"), line),
        (good.trim_end().to_string(), line),
        (entry(&[("Package", "")]), name),
        (entry(&[("Package", "a\"b")]), name),
        (entry(&[("Package", "-a")]), name),
        (entry(&[("Package", "a b")]), name),
        (entry(&[("Package", "\u{fffd}")]), name),
        (entry(&[("Status", " ")]), status),
        (entry(&[("Status", "install ok")]), status),
        (entry(&[("Status", "install ok installed x")]), status),
        (entry(&[("Status", "install ok bogus")]), status),
        (entry(&[("Version", "")]), version),
        (entry(&[("Version", " ")]), version),
        (entry(&[("Version", "1 2")]), version),
        (
            entry(&[("Version", ""), ("Status", "install ok unpacked")]),
            version,
        ),
        (entry(&[("Source", "()")]), version),
        (entry(&[("Source", "ss ()")]), version),
        (entry(&[("Source", "ss (4 5)")]), version),
        (with("Version: 1"), field),
        (with("STATUS: install ok installed"), field),
        // One name with two entries: each needs `Multi-Arch: same` and its own architecture.
        (good.repeat(2), package),
        (good.clone() + &entry(&[other]), package),
        (good.clone() + &entry(&[other, same]), package),
        (entry(&[other, same]) + &good, package),
        (good.clone() + &entry(&[other, config]), package),
    ] {
        assert_eq!(packages(&text), Err(ParseError(want)), "{text:?}");
    }
}

/// `dpkg-query` leaves out an entry with no status, and only warns about a line of blanks inside a
/// field. The parser refuses both.
#[test]
fn package_versions_refuses_two_forms_that_dpkg_accepts() {
    let good = package_entry(&[("Package", "bb")]);
    for (entry, want) in [
        (
            package_entry(&[("Status", "")]),
            "an entry of the package status has no status or an unknown one",
        ),
        (
            package_entry(&[("Description", "x\n a\n \n b")]),
            "a line of the package status has an unexpected form",
        ),
        (
            package_entry(&[("Description", "x\n \t")]),
            "a line of the package status has an unexpected form",
        ),
    ] {
        let text = entry + &good;
        assert_eq!(packages(&text), Err(ParseError(want)), "{text:?}");
    }
}

/// dpkg takes the later of two entries of one name and architecture in these cases. The parser
/// refuses them, so it never prints a state that another entry of the file contradicts.
#[test]
fn package_versions_refuses_a_repeated_architecture_that_dpkg_accepts() {
    let good = package_entry(&[]);
    let gone = package_entry(&[("Status", "unknown ok not-installed")]);
    let same = ("Multi-Arch", "same");
    for text in [
        good.clone() + &gone,
        gone.clone() + &good,
        package_entry(&[same]) + &package_entry(&[same, ("Version", "2")]),
    ] {
        assert_eq!(
            packages(&text),
            Err(ParseError("the package status repeats a package")),
            "{text:?}"
        );
    }
}

#[test]
fn package_versions_applies_the_journal() {
    for release in ["debian-13", "ubuntu-24.04"] {
        let status = fixture("dpkg_status", &format!("{release}.status"));
        let journal = recorded_journal(release);
        assert_eq!(journal.len(), 3, "{release}");
        for (files, state) in ["installed", "half-configured", "unpacked", "half-installed"]
            .into_iter()
            .enumerate()
        {
            let value = package_versions(&status, &journal[..files]).unwrap();
            let want = format!("seawall-fixture all 1.0 seawall-fixture-source 0.9 {state}");
            assert_eq!(value.lines().last(), Some(want.as_str()), "{release}");
            assert_eq!(value.lines().count(), 5, "{release}");
        }
    }
    let same = ("Multi-Arch", "same");
    let arm = ("Architecture", "arm64");
    let gone = [("Status", "unknown ok not-installed"), ("Version", "")];
    let one = package_entry(&[]);
    let pair = package_entry(&[same]) + &package_entry(&[same, arm]);
    let bb = package_entry(&[("Package", "bb")]);
    for (status, journal, want) in [
        // The last file counts.
        (
            one.clone(),
            vec![
                package_entry(&[("Version", "2")]),
                package_entry(&[("Version", "3")]),
            ],
            &["aa amd64 3 aa 3 installed"][..],
        ),
        // A package that was not there.
        (
            one.clone(),
            vec![bb.clone()],
            &["aa amd64 1 aa 1 installed", "bb amd64 1 bb 1 installed"],
        ),
        // A removal, with and without its settings left.
        (
            one.clone() + &bb,
            vec![package_entry(&gone)],
            &["bb amd64 1 bb 1 installed"],
        ),
        (
            one.clone() + &bb,
            vec![package_entry(&[("Status", "deinstall ok config-files")])],
            &["bb amd64 1 bb 1 installed"],
        ),
        // Another architecture takes the place of the package.
        (
            one.clone(),
            vec![package_entry(&[arm])],
            &["aa arm64 1 aa 1 installed"],
        ),
        // dpkg refuses this one, because two architectures are installed.
        (
            pair.clone(),
            vec![package_entry(&[])],
            &["aa amd64 1 aa 1 installed"],
        ),
        // One of a pair changes alone.
        (
            pair.clone(),
            vec![package_entry(&[same, arm, ("Version", "2")])],
            &["aa amd64 1 aa 1 installed", "aa arm64 2 aa 2 installed"],
        ),
        (
            pair,
            vec![package_entry(&[&[same, arm], &gone[..]].concat())],
            &["aa amd64 1 aa 1 installed"],
        ),
    ] {
        let value = package_versions(&status, &journal).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{journal:?}");
    }
    assert_eq!(
        package_versions(&one, &["#padding\n".to_string()]),
        Err(ParseError(
            "a line of the package status has an unexpected form"
        ))
    );
}

// --- apt_sources ---------------------------------------------------------------------------------

fn one_line(text: &str) -> Result<String, ParseError> {
    apt_sources(&[(Format::OneLine, text.to_string())])
}

fn deb822(text: &str) -> Result<String, ParseError> {
    apt_sources(&[(Format::Deb822, text.to_string())])
}

/// The value of a recorded or made file, by the ending of its name.
fn source_file(name: &str) -> (Format, String) {
    (source_format(name).unwrap(), fixture("apt_sources", name))
}

#[test]
fn apt_sources_of_the_releases() {
    let jammy: Vec<String> = [
        "jammy main,restricted",
        "jammy-updates main,restricted",
        "jammy universe",
        "jammy-updates universe",
        "jammy multiverse",
        "jammy-updates multiverse",
        "jammy-backports main,restricted,universe,multiverse",
        "jammy-security main,restricted",
        "jammy-security universe",
        "jammy-security multiverse",
    ]
    .iter()
    .map(|rest| format!("deb http://ports.ubuntu.com/ubuntu-ports/ {rest}"))
    .collect();
    let noble: Vec<String> = [
        "noble",
        "noble-updates",
        "noble-backports",
        "noble-security",
    ]
    .iter()
    .map(|suite| {
        format!(
            "deb http://ports.ubuntu.com/ubuntu-ports/ {suite} main,universe,restricted,multiverse"
        )
    })
    .collect();
    let debian = |suite: &str| {
        vec![
            format!("deb http://deb.debian.org/debian {suite} main"),
            format!("deb http://deb.debian.org/debian {suite}-updates main"),
            format!("deb http://deb.debian.org/debian-security {suite}-security main"),
        ]
    };
    for (names, want) in [
        (&["debian-12.debian.sources"][..], debian("bookworm")),
        (&["debian-13.debian.sources"], debian("trixie")),
        (&["ubuntu-22.04.sources.list"], jammy),
        (
            &["ubuntu-24.04.sources.list", "ubuntu-24.04.ubuntu.sources"],
            noble,
        ),
    ] {
        let files: Vec<_> = names.iter().map(|name| source_file(name)).collect();
        let value = apt_sources(&files).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{names:?}");
        assert!(Fact::AptSources.can_print(&value), "{names:?}");
    }
    assert_eq!(
        one_line(&fixture("apt_sources", "ubuntu-24.04.sources.list")).unwrap(),
        "none"
    );
}

/// The files keep their order, and one source in two files gives two lines.
#[test]
fn apt_sources_keeps_the_order_of_the_files() {
    let b = (Format::OneLine, "deb http://b.example x main\n".to_string());
    let a = (Format::OneLine, "deb http://a.example x main\n".to_string());
    let value = apt_sources(&[b.clone(), a, b]).unwrap();
    assert_eq!(
        value,
        "deb http://b.example x main\ndeb http://a.example x main\ndeb http://b.example x main"
    );
    assert!(Fact::AptSources.can_print(&value));
    assert_eq!(apt_sources(&[]).unwrap(), "none");
}

/// The made files, each with the sources that `apt-get indextargets` printed for it, without their
/// secrets.
#[test]
fn apt_sources_of_the_made_files() {
    for (name, want) in [
        (
            "made.options.list",
            &[
                "deb http://deb.debian.org/options trixie main",
                "deb http://deb.debian.org/tabs trixie main,contrib",
                r"deb-src http://deb.debian.org/a\040path trixie main",
                r"deb cdrom:[Debian\040GNU/Linux\04012\040_Bookworm_]/ bookworm main",
                "deb http://deb.debian.org/flat ./ -",
                "deb http://deb.debian.org/$(ARCH) $(ARCH)/ -",
                r"deb http://deb.debian.org/comma trixie a\054b,main",
            ][..],
        ),
        (
            "made.crlf.list",
            &[
                "deb http://deb.debian.org/crlf trixie main,contrib",
                "deb http://deb.debian.org/crlf-flat ./ -",
            ],
        ),
        (
            "made.credentials.list",
            &[
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://*** trixie main",
                "deb mirror+http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
            ],
        ),
        (
            "made.credentials.sources",
            &[
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
            ],
        ),
        (
            "made.entries.sources",
            &[
                "deb http://deb.debian.org/a trixie main,contrib",
                "deb http://deb.debian.org/a trixie-updates main,contrib",
                "deb http://deb.debian.org/b trixie main,contrib",
                "deb http://deb.debian.org/b trixie-updates main,contrib",
                "deb-src http://deb.debian.org/a trixie main,contrib",
                "deb-src http://deb.debian.org/a trixie-updates main,contrib",
                "deb-src http://deb.debian.org/b trixie main,contrib",
                "deb-src http://deb.debian.org/b trixie-updates main,contrib",
                "deb http://deb.debian.org/last ./ -",
                r"deb http://deb.debian.org/after-cr trixie a\054b,main",
            ],
        ),
    ] {
        let value = apt_sources(&[source_file(name)]).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{name}");
        assert!(Fact::AptSources.can_print(&value), "{name}");
    }
}

const SOURCE_FORM: ParseError = ParseError("an apt source has an unexpected form");
const SOURCE_TYPE: ParseError = ParseError("an apt source has an unknown type");
const SOURCE_CREDENTIALS: ParseError =
    ParseError("an apt source has a user or password in an unexpected place");

#[test]
fn apt_sources_one_line_rules() {
    for (line, uri) in [
        (
            "deb [] http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb [a=b]  http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        // apt refuses this value of the option, which the parser does not check.
        (
            "deb [signed-by=k] http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb [ a=b c=\"d ] e\" ] http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb http://deb.debian.org/%zz%4 x main",
            "http://deb.debian.org/%zz%4",
        ),
        (
            "deb\u{b}http://deb.debian.org/d\u{c}x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb http://deb.debian.org/%C3%A9 x main",
            r"http://deb.debian.org/\303\251",
        ),
    ] {
        assert_eq!(
            one_line(line).unwrap(),
            format!("deb {uri} x main"),
            "{line}"
        );
    }
    for (line, want) in [
        ("deb", SOURCE_FORM),
        ("rpm http://h.example/d x main", SOURCE_TYPE),
        ("DEB http://h.example/d x main", SOURCE_TYPE),
        ("Types: deb", SOURCE_TYPE),
        ("deb h.example/d x main", SOURCE_FORM),
        ("deb http://h.example/d", SOURCE_FORM),
        ("deb http://h.example/d#x x main", SOURCE_FORM),
        ("deb http://h.example/d x", SOURCE_FORM),
        ("deb http://h.example/d ./ main", SOURCE_FORM),
        ("deb \"http://h.example/d x main", SOURCE_FORM),
        ("deb [a=b http://h.example/d x main", SOURCE_FORM),
        ("deb [a=b]http://h.example/d x main", SOURCE_FORM),
        ("deb [arch] http://h.example/d x main", SOURCE_FORM),
        ("deb [a=] http://h.example/d x main", SOURCE_FORM),
        ("deb [=abc] http://h.example/d x main", SOURCE_FORM),
        ("deb [a=b%5D http://h.example/d x main]", SOURCE_FORM),
        // Stricter than apt.
        ("deb :x x main", SOURCE_FORM),
        ("deb http:h.example/d x main", SOURCE_FORM),
        ("deb http:/h.example/d x main", SOURCE_FORM),
        ("deb mirror+http:h.example/d x main", SOURCE_FORM),
        ("deb File:/srv/repo x main", SOURCE_FORM),
        ("deb a_b://h.example/d x main", SOURCE_FORM),
        ("deb a!b://h.example/d x main", SOURCE_FORM),
        ("deb http://h.example/d \"\" main", SOURCE_FORM),
        ("deb http://h.example/d x \"\"", SOURCE_FORM),
        ("deb http://h.example/d x main \"y", SOURCE_FORM),
        ("deb http://h.example/d x main [y", SOURCE_FORM),
        ("deb http://h.example/d x main\0", SOURCE_FORM),
    ] {
        assert_eq!(one_line(line), Err(want), "{line:?}");
    }
}

#[test]
fn apt_sources_deb822_rules() {
    let entry = |first: &str| {
        format!("{first}\nTypes: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n")
    };
    let one = "deb http://h.example/*** x main";
    for off in [
        "no",
        "No",
        "FALSE",
        "off",
        "without",
        "disable",
        "0",
        "00",
        "+0",
        "-0",
        "0x0",
        "+0x0",
        "-0X00",
        "0000000000000000000000000000000000000000",
    ] {
        assert_eq!(
            deb822(&entry(&format!("Enabled: {off}"))).unwrap(),
            "none",
            "{off}"
        );
    }
    for on in [
        "yes", "maybe", "1", "+1", "-1", "no no", "", "+", "-", "++0", "-no", "0b0 0b0", "2 2",
    ] {
        assert_eq!(
            deb822(&entry(&format!("Enabled: {on}"))).unwrap(),
            one,
            "{on}"
        );
    }
    // Stricter than apt, which turns the entry off for some of these words, on all releases or on
    // some, and leaves it on for the others, such as `2`.
    for refused in [
        "2",
        "01",
        "1x",
        "0a",
        "0x",
        "0x1",
        "0b",
        "0b1",
        "0b00x",
        "0b0",
        "0B0",
        "-0b00",
        "+0b0",
        "0b100000000000000000000000000000000",
        "4294967296",
        "-4294967296",
        "0x100000000",
        "040000000000",
        "-99999999999999999999",
        "99999999999999999999",
    ] {
        assert_eq!(
            deb822(&entry(&format!("Enabled: {refused}"))),
            Err(SOURCE_FORM),
            "{refused}"
        );
    }
    for (text, want) in [
        ("", Ok("none")),
        ("# only\n\n# comments\n", Ok("none")),
        ("Types: deb\nEnabled: no\n", Ok("none")),
        ("Types:\nSuites: x\n", Ok("none")),
        ("Types: rpm\nEnabled: no\n", Err(SOURCE_TYPE)),
        (
            "Types: deb rpm\nURIs: http://h.example/d\nSuites: ./\n",
            Err(SOURCE_TYPE),
        ),
        (
            "URIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: ./ x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: h.example/d\nSuites: ./\n",
            Err(SOURCE_FORM),
        ),
        ("Types: deb\nEnabled: no\nx\n", Err(SOURCE_FORM)),
        // apt refuses this value of the option, which the parser does not check.
        (
            "Types: deb\nSigned-By: k\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Ok(one),
        ),
        // A line of carriage returns ends an entry.
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n\r\r\nEnabled: no\nTypes: deb\n",
            Ok(one),
        ),
        // Stricter than apt. In the first entry apt reads `\rEnabled` as an unknown field and uses the
        // source. In the second it reads `Enabled`, and in the third one more component.
        (
            "\rEnabled: no\nTypes: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\n\rEnabled: no\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n\rcontrib\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n\r \nTypes: deb\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: :x\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        // Stricter than apt, which joins the line with the next field and uses the source. In the
        // second entry that field is `Enabled: no`.
        (
            "Types: deb\nnote\nX-Foo: y\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\nnote\nEnabled: no\n",
            Err(SOURCE_FORM),
        ),
        ("Types: deb\0\n", Err(SOURCE_FORM)),
        // A one-line entry in a file of the other form.
        ("deb http://h.example/d x main\nx\n", Err(SOURCE_FORM)),
    ] {
        assert_eq!(deb822(text), want.map(str::to_string), "{text:?}");
    }
}

#[test]
fn apt_sources_prints_no_credentials() {
    let secret = "s3cret";
    for (uri, want) in [
        ("http://u:s3cret@h.example/d", "http://***@h.example/***"),
        ("http://u:s3cret%40h.example/d", "http://***@h.example/***"),
        ("http://s3cret@h.example", "http://***@h.example"),
        (
            "http://u:s3cret@deb.debian.org/debian",
            "http://***@deb.debian.org/debian",
        ),
        // An `@` after the first `/`, `?` or `#` is in a password or in a path.
        ("http://u:a/s3cret@h.example/d", "http://***"),
        ("http://u:a?s3cret@h.example/d", "http://***"),
        ("http://u:s3cret@h.example/@d", "http://***"),
        ("http://u:s3cret@h.example/%40d", "http://***"),
        ("https://h.example/a@s3cret/d", "https://***"),
        ("https://deb.debian.org/a@s3cret/d", "https://***"),
        ("https://h.example?a@s3cret", "https://***"),
        ("https://u@h.example/a%40s3cret", "https://***"),
        // A token in the path or the query.
        ("https://h.example/s3cret/d", "https://h.example/***"),
        ("https://h.example/d/s3cret/", "https://h.example/***"),
        ("https://h.example/d?t=s3cret", "https://h.example/***"),
        ("https://h.example?t=s3cret", "https://h.example"),
        ("https://h.example/?t=s3cret", "https://h.example/***"),
        (
            "https://deb.debian.org/debian?t=s3cret",
            "https://deb.debian.org/debian",
        ),
        ("https://deb.debian.org?/s3cret", "https://deb.debian.org"),
        (
            "mirror+https://h.example/s3cret",
            "mirror+https://h.example/***",
        ),
        // A text that is no plain host.
        ("https:///s3cret", "https://***"),
        ("https://s3cret!/d", "https://***"),
        ("https://[s3cret]/d", "https://***"),
        ("https://u@h:s3cret/d", "https://***"),
        ("https://$(ARCH)/d", "https://***"),
        ("http://h.example/", "http://h.example/***"),
        ("http://h.example", "http://h.example"),
        ("http://h.example:8080/d", "http://h.example:8080/***"),
        ("http://h.example:/d", "http://h.example:/***"),
        ("http://[::1]:80/d", "http://[::1]:80/***"),
        ("http://h.example/a:b", "http://h.example/***"),
        ("file:/srv/repo", "file:/srv/repo"),
        ("file:///srv/repo", "file:///srv/repo"),
        ("copy:/srv/repo", "copy:/srv/repo"),
        ("store:/srv/repo", "store:/srv/repo"),
        ("mirror+file:/srv/list", "mirror+file:/srv/list"),
        ("mirror+copy:/srv/list", "mirror+copy:/srv/list"),
        ("cdrom:[x]/", "cdrom:[x]/"),
    ] {
        let line = one_line(&format!("deb {uri} x main")).unwrap();
        assert_eq!(line, format!("deb {want} x main"), "{uri}");
        let entry = deb822(&format!("Types: deb\nURIs: {uri}\nSuites: ./\n")).unwrap();
        assert_eq!(entry, format!("deb {want} ./ -"), "{uri}");
        assert!(FieldForm::SourceUri.check(want), "{want}");
        if uri != want {
            assert!(!FieldForm::SourceUri.check(uri), "{uri}");
        }
    }
    // A password with a blank splits, and apt itself decodes one in a one-line entry.
    let decoded = one_line("deb http://u:a%20s3cret%2F@h.example/d x main").unwrap();
    assert_eq!(decoded, "deb http://*** x main");
    for text in [
        "deb http://u:s3cret x@h.example/d main",
        "deb http://u:1 s3cret@h.example/d main",
        "deb http://u:1 x s3cret%2540h.example/d",
        "deb http://[s3cret x main",
        "deb u:s3cret@h.example x@y main",
        "deb http:u:s3cret@h.example/d x main",
        "deb http:s3cret x main",
    ] {
        let error = one_line(text).unwrap_err();
        assert!(!format!("{error:?} {error}").contains(secret), "{text}");
    }
    for uris in [
        "http://u:first s3cret:rest@h.example/",
        "http://u:s3cret rest@h.example/",
        "u@s3cret:x",
        // The first part looks like a host with a port, and the rest like one more URI.
        "http://s3cret:1234 ab:cd@h.example/",
        "http://s3cret:1234 ab://cd@h.example/",
        "http://s3cret:1234 ab://cd%40h.example/",
        "http://s3cret file:/x@h.example/",
        "http://a.example/ http://u:s3cret@b.example/",
    ] {
        let error = deb822(&format!("Types: deb\nURIs: {uris}\nSuites: ./\n")).unwrap_err();
        assert!(!format!("{error:?} {error}").contains(secret), "{uris}");
    }
    for (suites, components) in [("s3cret@h x", "main"), ("x", "main s3cret%40h")] {
        let text = format!(
            "Types: deb\nURIs: http://h.example/d\nSuites: {suites}\nComponents: {components}\n"
        );
        assert_eq!(deb822(&text), Err(SOURCE_CREDENTIALS), "{text}");
    }
}

/// The path of a public archive prints, and that of any other host does not.
#[test]
fn apt_sources_prints_the_paths_of_public_archives() {
    for (host, public) in [
        ("deb.debian.org", true),
        ("security.debian.org", true),
        ("archive.debian.org", true),
        ("archive.ubuntu.com", true),
        ("security.ubuntu.com", true),
        ("ports.ubuntu.com", true),
        ("old-releases.ubuntu.com", true),
        ("esm.ubuntu.com", true),
        ("ppa.launchpadcontent.net", true),
        ("pt.archive.ubuntu.com", true),
        ("ftp.pt.debian.org", true),
        ("Deb.Debian.ORG", true),
        ("deb.debian.org:80", true),
        ("private-ppa.launchpadcontent.net", false),
        ("ftp.debian.org", false),
        ("abc.archive.ubuntu.com", false),
        ("1a.archive.ubuntu.com", false),
        (".archive.ubuntu.com", false),
        ("x.pt.archive.ubuntu.com", false),
        ("ftp.x.pt.debian.org", false),
        ("deb.debian.org.example", false),
        ("x-deb.debian.org", false),
        ("deb.debian.org.", false),
        ("ubuntu.com", false),
    ] {
        let path = if public { "/debian/" } else { "/***" };
        assert_eq!(
            one_line(&format!("deb http://{host}/debian/ x main")).unwrap(),
            format!("deb http://{host}{path} x main")
        );
        let field = format!("http://{host}/debian/");
        assert_eq!(FieldForm::SourceUri.check(&field), public, "{host}");
    }
}

/// apt puts the suite and the components into the path, so they hide what the path hides. A comment
/// can hold the rest of a password.
#[test]
fn apt_sources_prints_no_token_of_a_suite_or_component() {
    let other = "https://h.example";
    let public = "http://deb.debian.org/debian";
    for (uri, words, want) in [
        (other, "s3cret/debian/", "***/ -"),
        (other, "/s3cret/", "***/ -"),
        (other, "$(ARCH)/", "***/ -"),
        (other, "/", "/ -"),
        (other, "./", "./ -"),
        (other, "s3cret/debian main", "*** main"),
        (other, "x?t=s3cret main", "*** main"),
        (other, "x%2Fs3cret main", "*** main"),
        (other, "x s3cret/main main", "x ***,main"),
        (other, "x main?s3cret", "x ***"),
        (other, "a-1_b.c+d~e main", "a-1_b.c+d~e main"),
        (public, "a/b/ ", "a/b/ -"),
        (public, "x/updates main/debug", "x/updates main/debug"),
        (public, "x?t=s3cret main", "*** main"),
        (public, "x?t=s3cret/", "***/ -"),
        (public, "x main?t=s3cret", "x ***"),
        ("file:/srv/repo", "a/b?c/ ", "a/b?c/ -"),
    ] {
        let (suite, components) = words.split_once(' ').unwrap_or((words, ""));
        let line = one_line(&format!("deb {uri} {suite} {components}")).unwrap();
        let line = line.split_once(' ').unwrap().1;
        assert_eq!(line, format!("{uri} {want}"), "{words}");
        let entry = deb822(&format!(
            "Types: deb\nURIs: {uri}\nSuites: {suite}\nComponents: {components}\n"
        ))
        .unwrap();
        assert_eq!(entry, format!("deb {uri} {want}"), "{words}");
        assert!(Fact::AptSources.can_print(&entry), "{entry}");
    }
    for (uri, suite, components, valid) in [
        (other, "a/b", "main", false),
        (other, "a/", "-", false),
        (other, "x", "a/b", false),
        (other, "x", "main,a/b", false),
        ("https://***", "a/", "-", false),
        ("https://***@h.example", "a/", "-", false),
        (public, "x?a", "main", false),
        (public, "x", "main#a", false),
        ("http://***@deb.debian.org", "a/", "-", true),
        ("file:/srv", "a/", "-", true),
        (other, "x", "-", true),
        (public, "x@T0KEN", "main", false),
        (public, "x", "a%40b", false),
        ("file:/srv", "s3cret@h", "main", false),
        ("file:/srv", "x", "main,s@h", false),
        (other, "./", "main", false),
        (other, "***/", "main", false),
        (public, "x/", "main", false),
    ] {
        let line = format!("deb {uri} {suite} {components}");
        assert_eq!(Fact::AptSources.can_print(&line), valid, "{line}");
    }
    // The URIs of one entry have their own rules.
    assert_eq!(
        deb822(&format!(
            "Types: deb\nURIs: {other} {public}\nSuites: a/b/\n"
        ))
        .unwrap(),
        format!("deb {other} ***/ -\ndeb {public} a/b/ -")
    );
    for line in [
        "deb https://u:12 x two#s3cret@h.example/d x main",
        "deb https://u:12 x two #s3cret@h.example/d x main",
        "deb https://u:12 x two # s3cret%40h.example/d x main",
        "deb https://h.example x two#s3cret@h.example/d x main",
        "deb https://h.example/d x two#s3cret@h.example/d x main",
        "deb https://u!v:12 x two #s3cret@h.example/d x main",
        "deb https://u:12?a/b x two #s3cret@h.example/d x main",
        "deb https://u:p@h.example x two #s3cret@h.example/d x main",
    ] {
        assert_eq!(one_line(line), Err(SOURCE_CREDENTIALS), "{line}");
    }
    for line in [
        format!("deb {public} x main # ask a@h.example"),
        format!("deb {public} x main#ask a@h.example"),
        "deb file:/srv/repo x main#ask a@h.example".to_string(),
        format!("deb {other} x main # ask a@h.example"),
        format!("deb {other} x main\t#ask a%40h.example"),
        format!("deb {other}/debian x main # ask a@h.example"),
        format!("deb {other}:8080/debian x main # ask a@h.example"),
        "deb https://[::1] x main # ask a@h.example".to_string(),
        format!("deb {other} x main # a comment"),
        format!("deb {other}:8080 x main# a comment"),
        "# deb https://u:s3cret@h.example x main".to_string(),
    ] {
        assert!(!one_line(&line).unwrap().contains('@'), "{line}");
    }
}

/// The bytes of a printed word: each `\ooo` is one byte, and any other text stands for itself.
fn unescaped(word: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = word;
    while let Some(c) = rest.chars().next() {
        let octal = rest.get(1..4).filter(|_| c == '\\');
        let (byte, read) = match octal.and_then(|digits| u8::from_str_radix(digits, 8).ok()) {
            Some(byte) => (byte, 4),
            None => (u8::try_from(c).unwrap(), 1),
        };
        bytes.push(byte);
        rest = &rest[read..];
    }
    bytes
}

/// A one-line entry whose words are these bytes: apt decodes each `%xx`, and `""` is an empty word.
fn encoded_entry(uri: &str, suite: &str, components: &str) -> String {
    let encoded = |word: &str| -> String {
        let bytes = unescaped(word);
        let encoded: String = bytes.iter().map(|byte| format!("%{byte:02x}")).collect();
        format!(" \"\"{encoded}")
    };
    let mut entry = format!("deb{}{}", encoded(uri), encoded(suite));
    // Behind a suite that is a path, `-` says that there is no component.
    if !(components == "-" && suite.ends_with('/')) {
        entry.extend(components.split(',').map(encoded));
    }
    entry
}

/// The form of the fact accepts exactly the lines that the parser prints. The entry of the words of
/// a line gives that line when the line is valid, and an error or another line when it is not.
#[test]
fn apt_sources_form_is_what_the_parser_prints() {
    let uris = [
        "https://h.example",
        "https://h.example/",
        "https://h.example/***",
        "https://h.example/a",
        "https://h.example:80",
        "https://h.example:s3cret",
        "https://[::1]:80/***",
        "https://***",
        "https://***/***",
        "https://a!b",
        "https://***@h.example",
        "https://***@h.example/***",
        "https://u@h.example",
        "https://u:p%40h.example/***",
        "https://h.example/***?a",
        "https:h.example",
        "https:///",
        "http://deb.debian.org",
        "http://deb.debian.org/debian",
        "http://***@deb.debian.org/a\\040b",
        "http://deb.debian.org/a b",
        "http://deb.debian.org/a\\141",
        "http://deb.debian.org/a@b",
        "http://deb.debian.org/a?b",
        "http://deb.debian.org:x/a",
        "file:/srv",
        "file:///srv?a#b",
        "file:***@h/d",
        "file:u@h/d",
        "file:u:p",
        "cdrom:[a\\040b]/",
        "store:",
        "a_b://h.example",
        ":x",
        "x",
        "",
    ];
    let words = [
        "x",
        "-",
        "/",
        "./",
        "a/",
        "/a/",
        "***",
        "***/",
        "****",
        "***/a",
        "a/b",
        "a?b",
        "a#b/",
        "a%2fb",
        "a@b",
        "@",
        "a@b/",
        "a%40b",
        "%40/",
        "%4",
        "a~b+c_d.e-1",
        "$(ARCH)/",
        "a\\040b",
        "a\\054b",
        "a\\054b/",
        "a\\100b",
        "a\\141",
        "a\\04",
        "a\\",
        "\\000",
        "\\377/",
        "a b",
        ",",
        "a,b",
        "a,",
        "a,b/",
        "a,***",
        "a,a@b",
        "-,-",
        "a!b",
        "",
    ];
    let (mut valid, mut refused, mut changed) = (0, 0, 0);
    let mut check = |uri: &str, suite: &str, components: &str| {
        let line = format!("deb {uri} {suite} {components}");
        let printed = one_line(&encoded_entry(uri, suite, components));
        let same = printed.as_ref() == Ok(&line);
        assert_eq!(
            Fact::AptSources.can_print(&line),
            same,
            "{line:?}: {printed:?}"
        );
        match printed {
            Ok(_) if same => valid += 1,
            Ok(printed) => {
                assert!(
                    Fact::AptSources.can_print(&printed),
                    "{line:?}: {printed:?}"
                );
                changed += 1;
            }
            Err(_) => refused += 1,
        }
    };
    for uri in uris {
        for suite in words {
            for components in words {
                check(uri, suite, components);
            }
        }
    }
    // Each byte in each field, as itself and as an escape.
    for uri in ["https://h.example", "http://deb.debian.org/d", "file:/srv"] {
        for byte in 0..=u8::MAX {
            let plain = byte.is_ascii().then(|| char::from(byte).to_string());
            for text in [Some(format!("\\{byte:03o}")), plain].into_iter().flatten() {
                check(&format!("{uri}{text}"), "x", "main");
                check(uri, &format!("x{text}"), "main");
                check(uri, &format!("x{text}/"), "-");
                check(uri, "x", &format!("main{text}"));
            }
        }
    }
    assert!(
        valid > 1000 && refused > 1000 && changed > 1000,
        "{valid} {refused} {changed}"
    );
}

#[test]
fn apt_sources_file_names() {
    for (name, want) in [
        ("a.list", Some(Format::OneLine)),
        ("e:f.list", Some(Format::OneLine)),
        ("l_m-n.o.list", Some(Format::OneLine)),
        ("debian.sources", Some(Format::Deb822)),
        ("b.list.save", None),
        (".h.list", None),
        (".list", None),
        ("c d.list", None),
        ("g~.list", None),
        ("h.LIST", None),
        ("i.list.", None),
        ("j+k.list", None),
        ("\u{e9}.sources", None),
        ("list", None),
        ("", None),
    ] {
        assert_eq!(source_format(name), want, "{name:?}");
    }
}

/// Every prefix of every fixture of the two facts, also with a character that is cut, gives a value
/// of the fact's form or an error, and never the secret.
#[test]
fn package_facts_never_panic_on_a_cut_file() {
    let check = |fact: Fact, value: Result<String, ParseError>| {
        let shown = format!("{value:?}");
        assert!(!shown.contains(TOKEN), "{shown}");
        if let Ok(value) = value {
            assert!(fact.can_print(&value), "{value}");
        }
    };
    let cuts = |text: &str| -> Vec<String> {
        let bytes = [text.as_bytes(), "\u{e9}".as_bytes()].concat();
        (0..=bytes.len())
            .map(|end| String::from_utf8_lossy(&bytes[..end]).into_owned())
            .collect()
    };
    for name in fixture_names("dpkg_status", "") {
        if !name.contains(".status") && !name.contains(".updates.") {
            continue;
        }
        let whole = fixture("dpkg_status", &name);
        for cut in cuts(&whole) {
            check(Fact::PackageVersions, packages(&cut));
            check(Fact::PackageVersions, package_versions(&whole, &[cut]));
        }
    }
    for name in fixture_names("apt_sources", "") {
        for cut in cuts(&fixture("apt_sources", &name)) {
            check(Fact::AptSources, one_line(&cut));
            check(Fact::AptSources, deb822(&cut));
        }
    }
}

/// An entry of 1 MiB whose types, URIs and suites give over 10^14 lines is refused at the output
/// limit, before the lines are built.
#[test]
fn apt_sources_stops_at_the_output_limit() {
    let third = 1024 * 1024 / 3;
    let types = "deb ".repeat(third / 4);
    let uris = "file: ".repeat(third / 6);
    let suites = "/ ".repeat(third / 2);
    let text = format!("Types: {types}\nURIs: {uris}\nSuites: {suites}\n");
    assert!(types.len() / 4 * (uris.len() / 6) * (suites.len() / 2) > 1_000_000_000);
    assert_eq!(
        deb822(&text),
        Err(ParseError("the value has an unexpected form"))
    );
}
