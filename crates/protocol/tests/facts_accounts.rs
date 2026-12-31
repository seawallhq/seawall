//! The arguments of `account_state`, `accounts` and `groups`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::passwd_shadow::{
    self, AccountContext, HomeError, Letter, account_shadow, account_state, accounts_value, expiry,
    group_name, groups_value, owner_name, status_letter, without_hashes,
};
use protocol::parse::{FileMeta, ParseError};

use common::{
    MACHINES, TOKEN, each_file_has_a_secret, fixture, fixture_names, holds_no_secret, home,
    planted, takes_no_argument, takes_one_argument,
};

#[test]
fn arguments() {
    takes_one_argument(Fact::AccountState, "admin", "Admin");
    takes_no_argument(Fact::Accounts);
    takes_no_argument(Fact::Groups);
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

const TODAY: u64 = 20_806;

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
            Ok(if path == "/nonexistent" {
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
                "systemd-network 998 998 /usr/sbin/nologin locked -1 -1 -1 -1 1 no yes 0755 yes root",
                "seawall-read 999 989 /bin/sh locked -1 -1 -1 -1 -1 no yes 0755 yes root",
            ],
            vec!["root 0 -", "shadow 42 -", "adm 4 -"],
        ),
        (
            "ubuntu-24.04",
            34,
            62,
            vec![
                "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0755 yes yes",
                "tss 104 104 /bin/false locked -1 -1 -1 -1 -1 no yes 0755 yes root",
                "sync 4 65534 /bin/sync locked 0 99999 7 -1 -1 no yes 0755 yes root",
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
            Ok(format!("a 1000 50 /bin/sh {want} yes 0755 no root")),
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
            format!("a 1000 50 /bin/sh {rest} yes 0755 no root"),
        ),
        (
            "a:x:00:0050::/h:/s",
            format!("a 0 50 /s {rest} yes 0755 yes yes"),
        ),
        // The edges of UID_MIN and of a UID, and a GID with no group.
        (
            "a:x:999:51::/h:/s",
            format!("a 999 51 /s {rest} no 0755 yes root"),
        ),
        (
            "a:x:4294967295:4294967295::/h:/s",
            format!("a 4294967295 4294967295 /s {rest} no 0755 no root"),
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
    let read = |stat: &mut dyn FnMut(&str) -> Result<Option<FileMeta>, HomeError>| {
        accounts_value(
            &passwd_shadow::passwd(
                "a:x:7:0::/a:/s\nb:x:7:0:::/s\nc:x:7:0::rel:/s\nd:x:7:0::/d:/s\ne:x:7:0::/e:/s",
            )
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
    assert_eq!(asked, ["/a", "/d", "/e"]);
    assert!(value.starts_with("a 7 0 /s locked -1 -1 -1 -1 -1 no no 4007 no yes\n"));
    let value = read(&mut |path| match path {
        "/a" => Err(HomeError::Unreadable),
        "/e" => Err(HomeError::Closed),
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
            ["closed", "no", "-"],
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

/// The fault: a byte of a hash leaves the file reader, or a file that `accounts` reads is refused.
#[test]
fn no_hash_is_left_in_the_text_of_the_reader() {
    let rest = "20000:0:99999:7:::";
    let long = "seawallfixturehash".repeat(4);
    for (start, kind) in [
        ("$y$j9T$", "yescrypt"),
        ("$gy$j9T$", "gost-yescrypt"),
        ("$6$", "sha512"),
        ("$5$", "sha256"),
        ("$2a$10$", "bcrypt"),
        ("$2b$10$", "bcrypt"),
        ("$2x$10$", "bcrypt"),
        ("$2y$10$", "bcrypt"),
        ("$1$", "md5"),
        ("$7$", "unknown"),
        ("", "unknown"),
        ("!$6$", "!"),
        ("!!", "!"),
        ("*", "!"),
    ] {
        let text = format!("a:{start}{long}:{rest}\n");
        let sent = without_hashes(&text).unwrap();
        assert_eq!(sent, format!("a:{kind}:{rest}\n"));
        // The two texts read the same.
        assert_eq!(passwd_shadow::shadow(&sent), passwd_shadow::shadow(&text));
        assert_eq!(account_shadow(&sent, "a"), account_shadow(&text, "a"));
    }
    assert_eq!(
        without_hashes(&format!("a:ab0./CDefghij:{rest}\nb::{rest}")).unwrap(),
        format!("a:des:{rest}\nb::{rest}\n")
    );
    // An empty line refuses nothing, and a comment can hold an old hash.
    let text = format!("\n \t\n# a:$6$old:{rest}\n  #x\na:!:{rest}\n");
    assert_eq!(without_hashes(&text).unwrap(), format!("a:!:{rest}\n"));
    for line in [
        "a:$6$x".to_string(),
        format!("a:$6$x:{rest}:"),
        format!("a:b:$6$x{rest}"),
        "a:!:20000:0:99999:7::$6$x:".to_string(),
        "$6$x".to_string(),
    ] {
        let refused = without_hashes(&format!("b:!:{rest}\n{line}\n"));
        let form = "a line of /etc/shadow has an unexpected form";
        assert_eq!(refused, Err(ParseError(form)), "{line}");
    }
}

/// The fault: another letter or expiry than the one of `passwd -S` and `getent shadow`.
#[test]
fn the_shadow_line_of_one_account() {
    let text = "a:!x:1:::::20:\nb:::::::0:\nab:$y$x:1::::::\nc:*:::::::\nc:*:::::::\n";
    assert_eq!(account_shadow(text, "a"), Ok((Letter::L, Some(20))));
    assert_eq!(account_shadow(text, "b"), Ok((Letter::Np, Some(0))));
    assert_eq!(account_shadow(text, "ab"), Ok((Letter::P, None)));
    let lines = "/etc/shadow does not have exactly one line for the account";
    for name in ["c", "d", ""] {
        assert_eq!(account_shadow(text, name), Err(ParseError(lines)), "{name}");
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("passwd_shadow");
    holds_no_secret(|text| {
        vec![
            format!("{:?}", status_letter(text, "guest")),
            format!("{:?}", status_letter(text, "root")),
            format!("{:?}", expiry(text, "guest")),
            format!("{:?}", expiry(text, "root")),
            format!("{:?}", accounts(text, text, text)),
            format!("{:?}", passwd_shadow::shadow(text)),
            format!("{:?}", without_hashes(text)),
            format!(
                "{:?}",
                passwd_shadow::group(text).and_then(|g| groups_value(&g))
            ),
        ]
    });
}
