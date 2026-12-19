//! The parsers of the first slice's facts: each on the captured outputs of the four range machines,
//! and each rule of the shell helper it ports on inline cases.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use protocol::facts::{Fact, MAX_OUTPUT, ValueForm};
use protocol::parse::ParseError;
use protocol::parse::approvers::{self, ApproversError};
use protocol::parse::dpkg_status::{PackageVersion, package_version};
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::os_release;
use protocol::parse::passwd_shadow::{Letter, account_state, expiry, status_letter};
use protocol::parse::ss::{Listening, listening};
use protocol::parse::sshd::{
    Effective, MAX_INCLUDE_DEPTH, MatchFlags, effective, match_flags, password_login,
};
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

/// The fact value of ssh_password_login from the sshd fixtures of a machine.
fn ssh_value(machine: &str) -> (&'static str, Vec<String>) {
    let global = effective(&fixture("sshd", &format!("{machine}.sshd-T"))).unwrap();
    let drop_ins: Vec<String> = fixture_names("sshd", &format!("{machine}.sshd_config.d."))
        .iter()
        .map(|n| fixture("sshd", n))
        .collect();
    let files = HashMap::from([("/etc/ssh/sshd_config.d/*.conf", drop_ins)]);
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
                format!("{:?}", status_letter(&text, "guest")),
                format!("{:?}", status_letter(&text, "root")),
                format!("{:?}", expiry(&text, "guest")),
                format!("{:?}", expiry(&text, "root")),
                format!("{:?}", package_version(&text)),
                format!("{:?}", listening(&text, 22)),
                format!("{:?}", firewall(&text, 22, true, true)),
            ];
            if let Err(e) = os_release::parse(&text) {
                outputs.push(e.to_string());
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
    ] {
        assert_eq!(fw(&text, 22), form, "{text:?}");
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
