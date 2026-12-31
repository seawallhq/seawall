//! The arguments of `sudo_defaults` and `sudo_rules`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::{ParseError, sudoers};

use common::{TOKEN, fixture, takes_no_argument};

#[test]
fn arguments() {
    takes_no_argument(Fact::SudoDefaults);
    takes_no_argument(Fact::SudoRules);
}

const SUDO_MACHINES: [&str; 2] = ["debian", "ubuntu"];

const SUDO_FORM: ParseError = ParseError("cvtsudoers printed a line of an unexpected form");

const SHA224: &str = "sha224:0GomF8mNN3wlDt1HD9XldjJ3SNgpFdbjO1+NsQ==";

const SHA256: &str = "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

fn sudo_defaults(text: &str) -> Result<String, ParseError> {
    let value = sudoers::defaults(text);
    if let Ok(value) = &value {
        assert!(Fact::SudoDefaults.can_print(value), "{text:?}: {value:?}");
    }
    value
}

/// The rules of an output without aliases, so its plain and its expanded text are the same.
fn sudo_rules(text: &str) -> Result<String, ParseError> {
    let value = sudoers::rules(text, text, &[]);
    if let Ok(value) = &value {
        assert!(Fact::SudoRules.can_print(value), "{text:?}: {value:?}");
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
        // The machine had the rule of an earlier version.
        assert_eq!(value, [want, OLD_LINES[0], OLD_LINES[1]].join("\n"));
        assert!(Fact::SudoRules.can_print(&value));
    }
}

#[test]
fn sudoers_edge_machines() {
    for distribution in SUDO_MACHINES {
        let part = |name: &str| fixture("sudoers", &format!("{distribution}-edge.{name}"));
        let defaults = sudo_defaults(&part("plain")).unwrap();
        assert_eq!(
            defaults,
            "!authenticate - command\n!authenticate - user\n!requiretty - user\n!use_pty - all\nbadpass_message set all\nenv_check set user\nenv_keep set runas\nenv_reset - all\nlog_output - command\nlogfile /var/log/a\\040b.log host\nlogfile /x\\040y user\nmail_badpass - all\npasswd_tries set command\nsecure_path set all\ntimestamp_timeout -1 all\numask set user"
        );
        let files = sudo_drop_ins(&[("10-a", &part("10-a")), ("seawall", &part("seawall"))]);
        let rules = sudoers::rules(&part("plain"), &part("expanded"), &files).unwrap();
        assert!(Fact::SudoRules.can_print(&rules), "{rules}");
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
        assert_eq!(
            drop_in,
            [&want.join("\n"), OLD_LINES[0], OLD_LINES[1]].join("\n")
        );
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
            "Defaults !use_pty\nDefaults:guest use_pty\nDefaults:bob !use_pty\nDefaults:carol use_pty",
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

/// What is left of the entries of a narrower scope, as the sudo of each supported release applies
/// them: those for everyone, a host, a user and a run-as user in the order of the files, then those for
/// a command.
#[test]
fn sudoers_the_last_entry_of_a_scope_and_list_wins() {
    const ALL: &str = "Defaults";
    for list in [":guest", ":guest, !bob", "@h1", ">root", "!SH, /bin/a\\ b"] {
        let scoped = &format!("Defaults{list}");
        let scope = match list.as_bytes()[0] {
            b':' => "user",
            b'@' => "host",
            b'>' => "runas",
            _ => "command",
        };
        let check = |entries: &[(&str, bool)], want: &[(bool, &str)]| {
            for (on, off, on_line) in [
                ("use_pty", "!use_pty", "use_pty -"),
                ("logfile=/x", "!logfile", "logfile /x"),
            ] {
                let text: Vec<String> = entries
                    .iter()
                    .map(|(line, is_on)| format!("{line} {}", if *is_on { on } else { off }))
                    .collect();
                let mut want: Vec<String> = want
                    .iter()
                    .map(|(is_on, scope)| {
                        let line = if *is_on {
                            on_line.to_string()
                        } else {
                            format!("{off} -")
                        };
                        format!("{line} {scope}")
                    })
                    .collect();
                want.sort();
                assert_eq!(
                    sudo_defaults(&text.join("\n")).unwrap(),
                    want.join("\n"),
                    "{text:?}"
                );
            }
        };
        // Off, then on again for the same list, and the other way round.
        check(
            &[(ALL, true), (scoped, false), (scoped, true)],
            &[(true, "all"), (true, scope)],
        );
        check(
            &[(ALL, true), (scoped, true), (scoped, false)],
            &[(true, "all"), (false, scope)],
        );
        // An entry between them for another list changes nothing and stays.
        let other = &format!("Defaults{}x", &list[..1]);
        let other = if scope == "command" {
            "Defaults!/x"
        } else {
            other
        };
        check(
            &[(ALL, true), (scoped, false), (other, false), (scoped, true)],
            &[(true, "all"), (true, scope), (false, scope)],
        );
        // A later entry for everyone replaces it, unless it is for a command.
        if scope == "command" {
            check(
                &[(scoped, false), (ALL, true)],
                &[(true, "all"), (false, scope)],
            );
            check(
                &[(scoped, true), (ALL, false)],
                &[(false, "all"), (true, scope)],
            );
        } else {
            check(&[(scoped, false), (ALL, true)], &[(true, "all")]);
            check(&[(scoped, true), (ALL, false)], &[(false, "all")]);
        }
    }
    for (text, want) in [
        // Lists that overlap in part, or that have the same members in another order.
        (
            "Defaults:guest, bob !use_pty\nDefaults:guest use_pty",
            "!use_pty - user\nuse_pty - user",
        ),
        (
            "Defaults:guest !use_pty\nDefaults:guest, bob use_pty",
            "!use_pty - user\nuse_pty - user",
        ),
        (
            "Defaults:guest, bob !use_pty\nDefaults:bob, guest use_pty",
            "!use_pty - user\nuse_pty - user",
        ),
        // Another scope, and one text in two scopes.
        (
            "Defaults:guest !use_pty\nDefaults@h1 use_pty",
            "!use_pty - user\nuse_pty - host",
        ),
        (
            "Defaults:root !use_pty\nDefaults>root use_pty",
            "!use_pty - user\nuse_pty - runas",
        ),
        // One line.
        ("Defaults:guest !logfile, logfile=/x", "logfile /x user"),
        // A change of a list for everyone leaves the entry of a user in force.
        (
            "Defaults:guest env_keep=A\nDefaults env_keep+=B",
            "env_keep set all\nenv_keep set user",
        ),
        (
            "Defaults:guest !env_keep\nDefaults env_keep-=B",
            "!env_keep - user\nenv_keep set all",
        ),
    ] {
        assert_eq!(sudo_defaults(text).as_deref(), Ok(want), "{text:?}");
    }
}

/// An entry replaces an earlier one only in a form that sudo takes. The sudo of each supported release
/// gives the same result for each row: it skips the other forms and keeps the earlier value.
#[test]
fn sudoers_an_entry_that_sudo_refuses_replaces_nothing() {
    let long = &format!("logfile=/{}", "x".repeat(4095));
    for (first, first_line, later, later_line, replaces) in [
        ("!use_pty", "!use_pty -", "use_pty", "use_pty -", true),
        ("use_pty", "use_pty -", "!use_pty", "!use_pty -", true),
        ("!use_pty", "!use_pty -", "use_pty=1", "use_pty set", false),
        ("!use_pty", "!use_pty -", "use_pty+=1", "use_pty set", false),
        (
            "!authenticate",
            "!authenticate -",
            "authenticate",
            "authenticate -",
            true,
        ),
        (
            "!authenticate",
            "!authenticate -",
            "authenticate=foo",
            "authenticate set",
            false,
        ),
        (
            "!authenticate",
            "!authenticate -",
            "authenticate-=foo",
            "authenticate set",
            false,
        ),
        ("!logfile", "!logfile -", "logfile=/x", "logfile /x", true),
        ("logfile=/x", "logfile /x", "!logfile", "!logfile -", true),
        (
            "!logfile",
            "!logfile -",
            "logfile=rel",
            "logfile set",
            false,
        ),
        ("!logfile", "!logfile -", "logfile", "logfile -", false),
        (
            "!logfile",
            "!logfile -",
            "logfile+=/x",
            "logfile set",
            false,
        ),
        ("!logfile", "!logfile -", long, "logfile set", false),
        (
            "timestamp_timeout=60",
            "timestamp_timeout 60",
            "timestamp_timeout=4.5",
            "timestamp_timeout 5",
            true,
        ),
        (
            "timestamp_timeout=60",
            "timestamp_timeout 60",
            "!timestamp_timeout",
            "!timestamp_timeout -",
            true,
        ),
        (
            "timestamp_timeout=60",
            "timestamp_timeout 60",
            "timestamp_timeout=abc",
            "timestamp_timeout set",
            false,
        ),
        (
            "timestamp_timeout=60",
            "timestamp_timeout 60",
            "timestamp_timeout",
            "timestamp_timeout -",
            false,
        ),
        (
            "timestamp_timeout=60",
            "timestamp_timeout 60",
            "timestamp_timeout=153722867280912931",
            "timestamp_timeout 153722867280912931",
            false,
        ),
        (
            "exempt_group=g",
            "exempt_group set",
            "!exempt_group",
            "!exempt_group -",
            true,
        ),
        (
            "!exempt_group",
            "!exempt_group -",
            "exempt_group=h",
            "exempt_group set",
            true,
        ),
        (
            "exempt_group=g",
            "exempt_group set",
            "exempt_group",
            "exempt_group -",
            false,
        ),
        // No check reads this one, so the parser does not know which forms sudo takes.
        (
            "!env_keep",
            "!env_keep -",
            "env_keep=B",
            "env_keep set",
            false,
        ),
    ] {
        // The same list, everyone after a user, and everyone twice.
        for (list, later_list) in [(":guest", ":guest"), (":guest", ""), ("", "")] {
            let scope = |list: &str| if list.is_empty() { "all" } else { "user" };
            let mut want = vec![format!("{later_line} {}", scope(later_list))];
            if !replaces {
                want.push(format!("{first_line} {}", scope(list)));
            }
            want.sort();
            let text = format!("Defaults{list} {first}\nDefaults{later_list} {later}");
            assert_eq!(sudo_defaults(&text).unwrap(), want.join("\n"), "{text}");
        }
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
    let own = OLD_RULE.split_inclusive('\n').next().unwrap();
    let merged = format!("{x}\n{y}\n{x}\n{own}\n{own}");
    let rules = |files: &[(&str, &str)]| {
        let value = sudoers::rules(&merged, &merged, &sudo_drop_ins(files)).unwrap();
        assert!(Fact::SudoRules.can_print(&value), "{value}");
        value
    };
    let helper = "seawall-read root NOPASSWD /usr/local/sbin/seawall-helper";
    // Equal texts in two files are two lines.
    assert_eq!(
        rules(&[("a b", x), ("b", own), ("c", x), ("seawall", own)]),
        format!(
            "/etc/sudoers.d/a\\040b guest - - /x\n/etc/sudoers guest - - /y\n/etc/sudoers.d/c guest - - /x\n/etc/sudoers.d/b {helper}\n/etc/sudoers.d/seawall {helper}"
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

/// A byte that is no UTF-8 keeps its own escape, so two rules that differ only in it are two lines.
#[test]
fn sudoers_bytes_that_are_no_utf8() {
    let ff = b"a\xff ALL = ALL\n".to_vec();
    let fe = b"a\xfe ALL = ALL\n".to_vec();
    let merged = [ff.as_slice(), b"\n", &fe].concat();
    let value = sudoers::rules(&merged, &merged, &[]).unwrap();
    assert_eq!(
        value,
        "/etc/sudoers a\\377 - - ALL\n/etc/sudoers a\\376 - - ALL"
    );
    assert!(Fact::SudoRules.can_print(&value));
    // The rule of a drop-in is matched by its bytes.
    let value = sudoers::rules(&merged, &merged, &[("x".to_string(), fe)]).unwrap();
    assert_eq!(
        value,
        "/etc/sudoers a\\377 - - ALL\n/etc/sudoers.d/x a\\376 - - ALL"
    );
    // A free text in Latin-1 does not hide the settings, and a path keeps its byte.
    let value =
        sudoers::defaults(b"Defaults passprompt=\"caf\xe9\", use_pty, logfile=/l\xe9").unwrap();
    assert_eq!(
        value,
        "logfile /l\\351 all\npassprompt set all\nuse_pty - all"
    );
    assert!(Fact::SudoDefaults.can_print(&value));
}

/// The rule that an earlier version of Seawall installed as `/etc/sudoers.d/seawall`, in the form that
/// `cvtsudoers` prints.
const OLD_RULE: &str = "\
seawall-read ALL = (root) NOPASSWD: /usr/local/sbin/seawall-helper inspect, /usr/local/sbin/seawall-helper inspect *
seawall-write ALL = (root) NOPASSWD: /usr/local/sbin/seawall-helper apply, /usr/local/sbin/seawall-helper apply *, /usr/local/sbin/seawall-helper confirm, /usr/local/sbin/seawall-helper confirm *, /usr/local/sbin/seawall-helper reverse, /usr/local/sbin/seawall-helper reverse *, /usr/local/sbin/seawall-helper inspect helper_checksum
";

/// The two lines of [`OLD_RULE`].
const OLD_LINES: [&str; 2] = [
    "/etc/sudoers.d/seawall seawall-read root NOPASSWD /usr/local/sbin/seawall-helper",
    "/etc/sudoers.d/seawall seawall-write root NOPASSWD /usr/local/sbin/seawall-helper",
];

/// The fault: a rule that an earlier version left on the target stays hidden.
#[test]
fn sudoers_the_rule_of_an_earlier_version_shows() {
    let files = sudo_drop_ins(&[("seawall", OLD_RULE)]);
    let value = sudoers::rules(OLD_RULE, OLD_RULE, &files).unwrap();
    assert_eq!(value, OLD_LINES.join("\n"));
    assert!(Fact::SudoRules.can_print(&value));
}

/// The recorded output of machines whose `/etc/sudoers.d/seawall` holds the rule of an earlier version, a rule
/// for `guest`, a changed copy of a rule and an `@include` of a file with a rule for `%ops`.
#[test]
fn sudoers_a_changed_drop_in_of_seawall() {
    for distribution in SUDO_MACHINES {
        let part = |name: &str| fixture("sudoers", &format!("{distribution}-own.{name}"));
        let plain = part("plain");
        let files = sudo_drop_ins(&[("seawall", &part("seawall"))]);
        let value = sudoers::rules(&plain, &plain, &files).unwrap();
        assert!(Fact::SudoRules.can_print(&value), "{value}");
        let lines: Vec<&str> = value.lines().filter(|l| l.contains(".d/")).collect();
        assert_eq!(
            lines,
            [
                OLD_LINES[0],
                "/etc/sudoers.d/seawall guest ALL NOPASSWD ALL",
                OLD_LINES[1],
                "/etc/sudoers.d/seawall %ops ALL - ALL",
            ]
        );
        assert!(!value.contains("/etc/sudoers seawall-"), "{value}");
    }
}

#[test]
fn sudo_value_forms() {
    let check = |fact: Fact, good: &[&str], bad: &[&str]| {
        for value in good {
            assert!(fact.can_print(value), "{fact:?} {value:?}");
        }
        for value in bad {
            assert!(!fact.can_print(value), "{fact:?} {value:?}");
        }
    };
    check(
        Fact::SudoDefaults,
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
        check(Fact::SudoRules, &[&main(good)], &[]);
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
        check(Fact::SudoRules, &[], &[&main(bad)]);
    }
    check(
        Fact::SudoRules,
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
            Fact::SudoRules.value_form().check_field(number, word),
            want,
            "{number} {word:?}"
        );
    }
    assert!(!Fact::SudoDefaults.value_form().check_field(4, "all"));
}

/// The forms of an include line. The fault: a form that sudo follows stays in the text, so its rules
/// are lost in silence, or a comment is taken for one.
#[test]
fn sudoers_include_lines() {
    use sudoers::Include::{File, Folder};
    let odd = Err(ParseError(
        "an include line of sudo has a form that is not read",
    ));
    for (line, want) in [
        (
            "@includedir /etc/sudoers.d\n",
            Ok(Some(Folder("/etc/sudoers.d"))),
        ),
        (
            "#includedir /etc/sudoers.d",
            Ok(Some(Folder("/etc/sudoers.d"))),
        ),
        (
            "@include /etc/sudoers.d/a.b-c_1",
            Ok(Some(File("/etc/sudoers.d/a.b-c_1"))),
        ),
        (" \t#include\t/a \t\n", Ok(Some(File("/a")))),
        ("#includes /a", Ok(None)),
        ("#include\"/a\"", Ok(None)),
        ("#includedirs /a", Ok(None)),
        ("# @include /a", Ok(None)),
        ("root ALL = ALL", Ok(None)),
        ("", Ok(None)),
        ("@include a", odd),
        ("@include /a.%h", odd),
        ("@include \"/a\"", odd),
        ("@include /a # why", odd),
        ("@include /a /b", odd),
        ("@include /a\\ b", odd),
        ("@include /a\\\n", odd),
        ("@include \\\n", odd),
        ("@include\\\n", odd),
        ("@include /a\r\n", odd),
        ("@include", odd),
        ("@include\"/a\"", odd),
        ("@includes /a", odd),
    ] {
        assert_eq!(sudoers::include(line.as_bytes(), false), want, "{line:?}");
    }
    assert_eq!(sudoers::include(b"@include /\xff", false), odd);
    // After a line that ends in a backslash.
    assert_eq!(sudoers::include(b"@include /a", true), odd);
    assert_eq!(sudoers::include(b"root ALL = ALL", true), Ok(None));
    for (line, want) in [
        ("a \\\n", true),
        ("a \\ \t\r\n", true),
        ("a \\ b\n", false),
        ("\n", false),
    ] {
        assert_eq!(sudoers::goes_on(line.as_bytes()), want, "{line:?}");
    }
}
