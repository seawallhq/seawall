//! The arguments of `ssh_password_login`, `sshd_host_keys`, `sshd_match_keywords` and `sshd_option`,
//! and the parsers of the facts on recorded outputs and on inline cases.

mod common;

use std::collections::HashMap;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::sshd::{
    Effective, MAX_INCLUDE_DEPTH, MAX_INCLUDES, MatchFlags, effective, host_keys, match_flags,
    match_keywords, opened, option, password_login,
};

use common::{
    MACHINES, TOKEN, each_file_has_a_secret, fixture, fixture_names, holds_no_secret, planted,
    takes_no_argument, takes_one_argument,
};

#[test]
fn arguments() {
    takes_no_argument(Fact::SshPasswordLogin);
    takes_one_argument(Fact::SshdOption, "banner", "Banner");
    takes_no_argument(Fact::SshdHostKeys);
    takes_no_argument(Fact::SshdMatchKeywords);
}

#[test]
fn fixtures_sshd_host_keys() {
    for machine in MACHINES {
        let paths = host_keys(fixture("sshd", &format!("{machine}.sshd-T")).as_bytes()).unwrap();
        let want = ["rsa", "ecdsa", "ed25519"].map(|t| format!("/etc/ssh/ssh_host_{t}_key"));
        assert_eq!(paths, want.map(String::into_bytes), "{machine}");
    }
}

#[test]
fn sshd_host_keys_lines() {
    let read = |lines: &[u8]| host_keys(&[b"port 22\n", lines, b"\nusepam yes"].concat());
    for (lines, want) in [
        (&b"hostkey /srv/key"[..], &[&b"/srv/key"[..]][..]),
        // The path is raw: blanks, bytes that are no UTF-8, and quotes.
        (b"hostkey /k d/key ", &[b"/k d/key "]),
        (b"hostkey /srv/\xff\"key\"", &[b"/srv/\xff\"key\""]),
        // A repeat stays, in the order of the output.
        (
            b"hostkey /b\nhostkey /a\nhostkey /b",
            &[b"/b", b"/a", b"/b"],
        ),
        // A relative path that sshd resolved in its working directory.
        (b"hostkey //keys/k", &[b"/keys/k"]),
        (b"hostkey ///keys//k", &[b"/keys//k"]),
        (b"hostkey (null)", &[]),
        (b"hostkey none", &[]),
        (b"hostkey (null)\nhostkey /a", &[b"/a"]),
        // Other keywords.
        (b"hostkeyagent none\nhostkeyalgorithms ssh-ed25519", &[]),
    ] {
        let want: Vec<Vec<u8>> = want.iter().map(|path| path.to_vec()).collect();
        assert_eq!(read(lines), Ok(want), "{}", lines.escape_ascii());
    }
    let form = ParseError("sshd -T printed a hostkey line with no absolute path");
    for lines in [
        &b"hostkey keys/k"[..],
        b"hostkey",
        b"hostkey ",
        b"hostkey  /a",
        b"hostkey (null) /a",
        b"hostkey /a\nhostkey k",
    ] {
        assert_eq!(read(lines), Err(form), "{}", lines.escape_ascii());
    }
    // An output that was cut before the port, or is of another program.
    for output in [&b""[..], b"hostkey /a", b"hostkey /a\nports 22"] {
        assert_eq!(
            host_keys(output),
            Err(ParseError("sshd -T printed no port line")),
            "{}",
            output.escape_ascii()
        );
    }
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
        ("Match User x\nPasswordAuthentication yes\x0c\n", p),
        ("Match User x\n\rPasswordAuthentication\r=\ryes\n", p),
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
        "Port 22\0\n",
        "\x0cPort 22\n",
        "Include \"\"\n",
        "Include # a\n",
        "Include a\"b\n",
        "Include \"a\n",
        // sshd takes these quotes away, so the file is not the one of this name.
        "Include 'a'\n",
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
        "Include rel.conf \"none/*.conf\" # don't read \"a b\"\n",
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

/// Files that include the same files many times stay under the limit of the depth, so the patterns
/// and the files have a limit of their own.
#[test]
fn sshd_include_total() {
    let many = ParseError("Include lines name too many files");
    let main = fixture("sshd", "included-often.sshd_config");
    // Twelve levels, each a file that includes the next level three times.
    let level = |pattern: &str| {
        let n: usize = pattern
            .strip_prefix("/etc/ssh/level-")
            .and_then(|p| p.strip_suffix(".conf"))
            .and_then(|n| n.parse().ok())
            .unwrap();
        Ok(if n < 12 {
            vec![main.replace("level-1.", &format!("level-{}.", n + 1))]
        } else {
            vec!["Port 22\n".to_string()]
        })
    };
    let mut calls = 0;
    let flags = match_flags(&main, |p| {
        calls += 1;
        level(p)
    });
    assert_eq!(flags, Err(many));
    assert!(calls <= MAX_INCLUDES, "{calls}");
    assert_eq!(match_keywords(&main, level), Err(many));

    assert_eq!(MAX_INCLUDES, 1024);
    let include = |lines: usize, files: usize| {
        match_flags(&"Include a\n".repeat(lines), |_| {
            Ok(vec![
                "Match all\nPasswordAuthentication yes\n".to_string();
                files
            ])
        })
    };
    let read = |password_yes| {
        Ok(MatchFlags {
            password_yes,
            kbd_yes: false,
        })
    };
    // A pattern counts, and so does each of its files.
    assert_eq!(include(512, 1), read(true));
    assert_eq!(include(513, 1), Err(many));
    assert_eq!(include(1, 1023), read(true));
    assert_eq!(include(1, 1024), Err(many));
    assert_eq!(include(1024, 0), read(false));
    assert_eq!(include(1025, 0), Err(many));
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

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("sshd");
    holds_no_secret(|text| {
        let mut outputs = vec![
            format!("{:?}", effective(text)),
            format!("{:?}", match_flags(text, |_| Ok(Vec::new()))),
            format!("{:?}", match_keywords(text, |_| Ok(Vec::new()))),
        ];
        for keyword in text.lines().filter_map(|l| l.split_whitespace().next()) {
            outputs.push(format!("{:?}", option(text, keyword)));
        }
        outputs
    });
}

/// The faults: a place that sshd opens is not in the list, or a line that names one in another form counts as
/// read.
#[test]
fn opened_gives_every_place_that_sshd_opens() {
    let paths = |text: &str| {
        let opened = opened(text);
        let all = [opened.includes, opened.host_keys, opened.certificates].concat();
        (all.join(" "), opened.whole)
    };
    for (text, want) in [
        ("Include /a/*.conf b.conf\n", "/a/*.conf /etc/ssh/b.conf"),
        ("\t include=\"/a/b\" \r\n", "/a/b"),
        ("INCLUDE = /a\nMatch all\nInclude /b\n", "/a /b"),
        (
            "HostKey /k\nHostCertificate c/k\nHostKeyAgent /s\n",
            "/k /c/k",
        ),
        ("HostKey none\nHostKey NONE\n#Include /a\n\nPort 22\n", ""),
        // sshd refuses the last line in a Match block, and not what is after it.
        ("Port\nMatch User a\nPort 22\nInclude /a\n", "/a"),
        // The blanks of sshd. A form feed is one only at the end, and no `\r` stands between two values.
        ("Include /a\x0c\nHostKey /k \x0c\t\r\x0c\n", "/a /k"),
        ("\rInclude\r/a\nInclude\r=\r/b\n", "/a /b"),
        ("Include /a\r/b\nInclude /c\x0c/d\n", "/a\r/b /c\x0c/d"),
        // A word that starts with `#` ends the values. Inside a word, it is a part of the path.
        ("HostKey /k # don't \"a b\"\n", "/k"),
        ("Include /a #~/b /c\nHostCertificate /c#d # /e\n", "/a /c#d"),
    ] {
        assert_eq!(paths(text), (want.to_string(), true), "{text:?}");
    }
    for (text, want) in [
        ("Include \"/a b\" /c\n", "/c"),
        ("Include '/a'\nInclude /c\n", "/c"),
        ("Include /a\\ b\n", "/etc/ssh/b"),
        ("Include ~/a \"\"\n", ""),
        ("\"Include\" /a\nHostKey /k\n", "/k"),
        ("Include\"/a\"\n", ""),
        ("Include\x0c/a\n\x0cInclude /b\n", ""),
        // sshd ends a line at a NUL and joins the next one to it.
        ("Include /a\0\nInclude /c\n", "/c"),
    ] {
        assert_eq!(paths(text), (want.to_string(), false), "{text:?}");
    }
}
