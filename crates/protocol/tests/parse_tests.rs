//! The parsers of the helper's facts: each on the captured outputs of the four range machines,
//! and each rule of the shell helper it ports on inline cases.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use protocol::facts::{Fact, MAX_OUTPUT, ValueForm};
use protocol::parse::ParseError;
use protocol::parse::approvers::{self, ApproversError};
use protocol::parse::cgroup::unit;
use protocol::parse::dpkg_status::{PackageVersion, package_version};
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::nft_input::{RuledPorts, firewall_input, seawall_tables};
use protocol::parse::os_release;
use protocol::parse::passwd_shadow::{Letter, account_state, expiry, status_letter};
use protocol::parse::ss::{Listening, Socket, listening, sockets};
use protocol::parse::sshd::{
    Effective, MAX_INCLUDE_DEPTH, MatchFlags, effective, match_flags, match_keywords, option,
    password_login,
};
use protocol::parse::systemd_show::{self, active_units};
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

/// Every parsed fixture file outside dpkg_status and ss holds a fake secret, and no parser output
/// or error, on any fixture file, holds one.
#[test]
fn fixtures_hold_no_secret_in_any_output() {
    let mut files = 0;
    for module in [
        "os_release",
        "sshd",
        "passwd_shadow",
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
    assert!(files >= 40, "{files} fixture files");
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
    let cases: [(&str, &str, &[u16], &[u16]); 18] = [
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
