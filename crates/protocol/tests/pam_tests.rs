//! `pam_stack` and `limits`: on the fixtures and on inline cases.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::limits::hard_limit;
use protocol::parse::pam::{Lookup, MAX_DEPTH, MAX_RULES, stack};
use protocol::tables::{PAM_ARGUMENTS, PAM_SERVICES, PamArgument};

const TOKEN: &str = "seawall-fixture-secret";
const MACHINES: [&str; 4] = ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"];

fn folder(module: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(module)
}

fn fixture(module: &str, name: &str) -> String {
    let path = folder(module).join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The stack of the service `s` over a map of files. The value must have the form of the fact.
fn expand(files: &[(&str, &str)]) -> Result<String, ParseError> {
    let files: HashMap<&str, &str> = files.iter().copied().collect();
    let got = stack("s", |name, _| Ok(files.get(name).map(|t| t.to_string())));
    if let Ok(value) = &got {
        assert!(Fact::PamStack.can_print(value), "{value:?}");
    }
    got
}

/// The stack of a service with one file.
fn one(text: &str) -> Result<String, ParseError> {
    expand(&[("s", text)])
}

fn machine_stack(machine: &str, service: &str) -> String {
    let got = stack(service, |name, _| {
        Ok(Some(fixture("pam", &format!("{machine}.{name}"))))
    })
    .unwrap();
    assert!(Fact::PamStack.can_print(&got), "{machine} {service}: {got}");
    got
}

// --- The fixtures -----------------------------------------------------------------------------

#[test]
fn the_default_machines() {
    const AUTH: &str = "auth [success=1,default=ignore] pam_unix.so nullok
auth requisite pam_deny.so -
auth required pam_permit.so <blanked>";
    for machine in MACHINES {
        let auth = match machine {
            "debian-13" | "debian-12" => AUTH.to_string(),
            _ => format!("{AUTH}\nauth optional pam_cap.so -"),
        };
        assert_eq!(machine_stack(machine, "common-auth"), auth, "{machine}");
        assert_eq!(
            machine_stack(machine, "common-password"),
            "password [success=1,default=ignore] pam_unix.so obscure,yescrypt
password requisite pam_deny.so -
password required pam_permit.so <blanked>",
            "{machine}"
        );
        let login = machine_stack(machine, "login");
        for line in [
            "auth optional pam_faildelay.so delay=3000000",
            "session [success=ok,ignore=ignore,module_unknown=ignore,default=bad] pam_selinux.so <blanked>",
            "session required pam_env.so <blanked>,<blanked>",
            "auth [success=1,default=ignore] pam_unix.so nullok",
            "password [success=1,default=ignore] pam_unix.so obscure,yescrypt",
        ] {
            assert!(
                login.lines().any(|l| l == line),
                "{machine}: {line}\n{login}"
            );
        }
        assert_eq!(
            login.contains("pam_lastlog.so -"),
            machine != "debian-13",
            "{machine}"
        );
        assert_eq!(
            login.contains("pam_umask.so -"),
            machine != "debian-12",
            "{machine}"
        );
        let su = machine_stack(machine, "su");
        assert!(su.starts_with("auth sufficient pam_rootok.so -\n"), "{su}");
        assert!(su.contains(&auth), "{su}");
    }
}

#[test]
fn fixtures_hold_no_secret_in_any_output() {
    for module in ["pam", "limits"] {
        for entry in fs::read_dir(folder(module)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let text = fixture(module, &name);
            assert!(text.contains(TOKEN), "{module}/{name} holds no {TOKEN}");
            let mut outputs = vec![format!("{:?}", hard_limit("core", &[&text]))];
            for machine in MACHINES {
                let load = |file: &str, _| {
                    let path = folder("pam").join(format!("{machine}.{file}"));
                    Ok(fs::read_to_string(path).ok().or(Some(text.clone())))
                };
                outputs.push(format!("{:?}", stack("other", load)));
            }
            for out in outputs {
                assert!(!out.contains(TOKEN), "{module}/{name}: {out}");
            }
        }
    }
}

// --- PAM --------------------------------------------------------------------------------------

#[test]
fn pam_lines() {
    for (text, want) in [
        ("auth required pam_unix.so", "auth required pam_unix.so -"),
        (
            "  AUTH\tRequired\t\tpam_unix.so  ",
            "auth required pam_unix.so -",
        ),
        (
            "-session optional pam_systemd.so",
            "session optional pam_systemd.so -",
        ),
        (
            "auth required pam_unix.so nullok # a",
            "auth required pam_unix.so nullok",
        ),
        (
            "auth required \\\n  pam_unix.so \\  \n nullok",
            "auth required pam_unix.so nullok",
        ),
        (
            "# auth required \\\nauth required a.so",
            "auth required a.so -",
        ),
        (
            "auth [ success=1   default=ignore ] a.so",
            "auth [success=1,default=ignore] a.so -",
        ),
        ("auth [default=die]a.so", "auth [default=die] a.so -"),
        (
            "auth [success = 1 default = ignore] a.so",
            "auth [success=1,default=ignore] a.so -",
        ),
        (
            "auth [success= ok\tignore =ignore default=2] a.so",
            "auth [success=ok,ignore=ignore,default=2] a.so -",
        ),
        ("auth [required] a.so", "auth required a.so -"),
        (
            "auth required /lib/security/a.so",
            "auth required /lib/security/a.so -",
        ),
        ("", "none"),
        ("# nothing\n\n", "none"),
    ] {
        assert_eq!(one(text).as_deref(), Ok(want), "{text:?}");
    }
    assert_eq!(expand(&[]).as_deref(), Ok("absent"));
}

/// A rule that PAM turns into one that always fails, and a file that it does not read.
#[test]
fn pam_refuses() {
    for text in [
        "auth",
        "auth required",
        "auth requird a.so",
        "auht required a.so",
        "auth [success=2",
        "auth [success=0] a.so",
        "auth [success=-1] a.so",
        "auth [success=4294967296] a.so",
        "auth [success] a.so",
        "auth [sucess=ok] a.so",
        "auth [success=okay-ish] a.so",
        "auth [] a.so",
        "auth required [a b.so]",
        "auth required a,b.so",
        "auth required a\u{1b}.so",
        "auth required a.so \\",
        "auth include",
        "@include",
        "auth include other",
        "auth substack other",
        "@include other",
        "auth include /etc/pam.d/s",
        "auth include ../s",
        "@include /etc/pam.d/s",
    ] {
        let got = one(text);
        assert!(got.is_err(), "{text:?}: {got:?}");
    }
}

#[test]
fn pam_includes() {
    let other = "auth required a.so\naccount required b.so\nauth include deep";
    let files = |main| {
        expand(&[
            ("s", main),
            ("other", other),
            ("deep", "auth optional c.so\npassword required d.so"),
        ])
    };
    for (main, want) in [
        (
            "auth include other",
            "auth required a.so -\nauth optional c.so -",
        ),
        (
            "auth substack other",
            "auth required a.so -\nauth optional c.so -",
        ),
        (
            "AUTH Include other",
            "auth required a.so -\nauth optional c.so -",
        ),
        ("-account include other", "account required b.so -"),
        ("session include other", "none"),
        (
            "@include other",
            "auth required a.so -\naccount required b.so -\nauth optional c.so -",
        ),
        (
            "auth required x.so\n@INCLUDE deep\nauth required y.so",
            "auth required x.so -\nauth optional c.so -\npassword required d.so -\nauth required y.so -",
        ),
    ] {
        assert_eq!(files(main).as_deref(), Ok(want), "{main:?}");
    }
    // The lines of @include keep to the type that an include around them asks for.
    let nested = expand(&[
        ("s", "auth include mid"),
        ("mid", "@include low"),
        ("low", "auth required a.so\nsession required b.so"),
    ]);
    assert_eq!(nested.as_deref(), Ok("auth required a.so -"));
    // A rule of another type is left out before its control is read, but an unknown type is not.
    let skipped = |line| expand(&[("s", "auth include o"), ("o", line)]);
    assert_eq!(skipped("session nonsense a.so").as_deref(), Ok("none"));
    assert!(skipped("nonsense required a.so").is_err());
}

/// The two kinds of include line look for their file in different folders.
#[test]
fn pam_lookups() {
    let mut seen = Vec::new();
    stack("s", |name, lookup| {
        seen.push((name.to_string(), lookup));
        Ok(Some(match name {
            "s" => "auth include a\nauth substack b\n@include c".to_string(),
            _ => String::new(),
        }))
    })
    .unwrap();
    let want = [
        ("s", Lookup::Service),
        ("a", Lookup::Service),
        ("b", Lookup::Service),
        ("c", Lookup::AtInclude),
    ];
    assert_eq!(seen, want.map(|(name, lookup)| (name.to_string(), lookup)));
    let failed = stack("s", |_, _| Err(ParseError("reason")));
    assert_eq!(failed, Err(ParseError("reason")));
}

#[test]
fn pam_depth_and_size() {
    // The service file is the first of a chain.
    let chain = |files: usize| {
        let mut read = 0;
        stack("s", |_, _| {
            read += 1;
            Ok(Some(if read == files {
                "auth required a.so".to_string()
            } else {
                "auth include next".to_string()
            }))
        })
    };
    assert_eq!(chain(MAX_DEPTH).as_deref(), Ok("auth required a.so -"));
    assert!(chain(MAX_DEPTH + 1).is_err());
    // A cycle, and one that goes round twice at each depth.
    assert!(one("auth include s").is_err());
    assert!(one("@include s\n@include s").is_err());
    let rules = |n: usize| one(&"auth required a.so\n".repeat(n));
    assert_eq!(rules(MAX_RULES).unwrap().lines().count(), MAX_RULES);
    assert!(rules(MAX_RULES + 1).is_err());
}

/// The fourth field of a rule with this module and these arguments.
fn arguments(module: &str, arguments: &str) -> String {
    let value = one(&format!("auth required {module} {arguments}")).unwrap();
    let fields: Vec<&str> = value.split(' ').collect();
    assert_eq!(fields.len(), 4, "{value}");
    fields[3].to_string()
}

#[test]
fn pam_arguments_that_are_printed() {
    for (name, form) in PAM_ARGUMENTS {
        let (good, bad): (&[&str], &[&str]) = match form {
            PamArgument::Flag => (&[""], &["=x", "x"]),
            PamArgument::Number => (&["=0", "=-1", "=900"], &["=", "=-", "=1x", "=+1", "=a"]),
            PamArgument::Group => (
                &["=sudo", "=_a-1"],
                &[
                    "",
                    "=",
                    "=Sudo",
                    "=1a",
                    "=a.b",
                    "=abcdefghijklmnopqrstuvwxyzabcdefg",
                ],
            ),
        };
        for value in good {
            let argument = format!("{name}{value}");
            assert_eq!(arguments("m.so", &argument), argument);
        }
        for value in bad {
            // deny is in the table with and without a number.
            let argument = format!("{name}{value}");
            assert_eq!(arguments("m.so", &argument), "<blanked>", "{argument}");
        }
    }
    for (given, want) in [
        ("use_authtok nullok retry=3", "use_authtok,nullok,retry=3"),
        ("passwd=pw nullok host=db", "<blanked>,nullok,<blanked>"),
        ("nullok,passwd=pw", "<blanked>"),
        ("[nullok, a b] audit", "<blanked>,audit"),
        ("[query=select \\] x] audit", "<blanked>,audit"),
        ("[nullok]", "nullok"),
        ("NULLOK", "<blanked>"),
    ] {
        assert_eq!(arguments("m.so", given), want, "{given}");
    }
    // Only pam_unix takes a longer word for nullok.
    assert_eq!(arguments("pam_unix.so", "nullok_secure"), "nullok");
    assert_eq!(
        arguments("/lib/security/pam_unix.so", "nullok_secure"),
        "nullok"
    );
    assert_eq!(arguments("pam_unix2.so", "nullok_secure"), "<blanked>");
}

/// `pam_unix.so` compares only the start of a hash word, so each prints as the module reads it.
#[test]
fn pam_unix_hash_words_print_as_the_module_reads_them() {
    for word in [
        "md5",
        "bigcrypt",
        "sha256",
        "sha512",
        "blowfish",
        "des",
        "gost_yescrypt",
        "yescrypt",
    ] {
        for given in [word.to_string(), format!("{word}X"), format!("{word}=1")] {
            assert_eq!(arguments("pam_unix.so", &given), word, "{given}");
        }
        // Another module does not know the longer word.
        assert_eq!(arguments("m.so", &format!("{word}_x")), "<blanked>");
        assert_eq!(arguments("pam_unix.so", &format!("x{word}")), "<blanked>");
    }
    for (given, want) in [
        ("yescrypt des", "yescrypt,des"),
        ("obscure desX", "obscure,des"),
        ("md5_x", "md5"),
        ("DES", "<blanked>"),
        ("de", "<blanked>"),
    ] {
        assert_eq!(arguments("/lib/security/pam_unix.so", given), want);
    }
}

/// A number of `pam_faillock.so` prints as the module reads it, whatever follows it.
#[test]
fn pam_faillock_numbers_print_as_the_module_reads_them() {
    for (given, want) in [
        ("fail_interval=60s", "fail_interval=60"),
        ("fail_interval=+60", "fail_interval=60"),
        ("[fail_interval= 60]", "fail_interval=60"),
        ("[fail_interval=\t\u{b}\u{c}\r60 s]", "fail_interval=60"),
        ("fail_interval=-1s", "fail_interval=-1"),
        ("fail_interval=0x10", "fail_interval=0"),
        ("unlock_time=never", "unlock_time=0"),
        ("unlock_time=2592000s", "unlock_time=2592000"),
        ("deny=5", "deny=5"),
        ("deny=05", "deny=05"),
        ("deny=-1x", "deny=-1"),
        ("deny=70000x", "deny=70000"),
        ("[deny= 100]", "deny=100"),
        // No number: the module keeps the earlier value.
        ("deny=abc", "<blanked>"),
        ("deny=", "<blanked>"),
        ("deny=-", "<blanked>"),
        ("deny=+-5", "<blanked>"),
        ("[deny=- 5]", "<blanked>"),
        ("deny=never", "<blanked>"),
        ("unlock_time=never1", "<blanked>"),
        ("[unlock_time= never]", "<blanked>"),
        ("fail_interval=never", "<blanked>"),
        ("unlock_time", "<blanked>"),
    ] {
        for module in ["pam_faillock.so", "/lib/security/pam_faillock.so"] {
            assert_eq!(arguments(module, given), want, "{given}");
        }
    }
    // The numbers of another module keep their one form.
    assert_eq!(arguments("pam_wheel.so", "deny=5x"), "<blanked>");
    assert_eq!(arguments("pam_faillock.so", "minlen=5x"), "<blanked>");
}

/// A number of `pam_unix.so` prints as the module of linux-pam 1.4.0 to 1.5.3 reads it, whatever
/// follows it. A value with no number is 0 there.
#[test]
fn pam_unix_numbers_print_as_the_module_reads_them() {
    for (given, want) in [
        ("5", "5"),
        ("5x", "5"),
        ("05", "5"),
        ("+5", "5"),
        ("-1", "-1"),
        ("-1x", "-1"),
        ("0x10", "0"),
        ("abc", "0"),
        ("", "0"),
        ("-", "0"),
        ("+-5", "0"),
        // The module keeps the low 32 bits of a 64-bit number.
        ("2147483647", "2147483647"),
        ("2147483648", "-2147483648"),
        ("4294967298", "2"),
        ("-4294967294", "2"),
        ("99999999999999999999", "-1"),
        ("-99999999999999999999", "0"),
    ] {
        for name in ["remember", "minlen", "rounds"] {
            for module in ["pam_unix.so", "/lib/security/pam_unix.so"] {
                assert_eq!(
                    arguments(module, &format!("{name}={given}")),
                    format!("{name}={want}"),
                    "{given}"
                );
            }
        }
    }
    assert_eq!(arguments("pam_unix.so", "[remember= 5 x]"), "remember=5");
    assert_eq!(
        arguments("pam_unix.so", "remember=5 remember=x"),
        "remember=5,remember=0"
    );
    // Without a value, and in another module.
    assert_eq!(arguments("pam_unix.so", "remember"), "<blanked>");
    assert_eq!(arguments("pam_unix.so", "deny=5x"), "<blanked>");
    assert_eq!(arguments("pam_pwhistory.so", "remember=5x"), "<blanked>");
}

/// The options that the catalogue's rows on `pam_stack` name are printed, so that a check can find
/// them. `groups` is the other fact that one of these rows reads.
#[test]
fn the_catalogue_names_only_arguments_that_are_printed() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/designs/check_library_catalogue.md");
    let text = fs::read_to_string(path).unwrap();
    let mut seen = 0;
    for row in text.lines().filter(|l| l.starts_with("| `")) {
        let Some(read) = row.split(" | ").find(|cell| cell.contains("`pam_stack ")) else {
            continue;
        };
        for word in read.split('`').skip(1).step_by(2) {
            if let Some(service) = word.strip_prefix("pam_stack ") {
                assert!(
                    PAM_SERVICES.iter().any(|(id, _)| *id == service),
                    "{service}"
                );
            } else if word != "groups"
                && !word.ends_with(".so")
                && word.bytes().any(|c| c.is_ascii_lowercase())
            {
                let name = word.split('=').next().unwrap();
                assert!(
                    PAM_ARGUMENTS.iter().any(|(n, _)| *n == name),
                    "{word}: {row}"
                );
                seen += 1;
            }
        }
    }
    assert!(seen >= 8, "{seen} options");
}

// --- limits -----------------------------------------------------------------------------------

#[test]
fn limits_of_the_default_machines() {
    let debian = [
        fixture("limits", "debian-13.limits.conf"),
        fixture("limits", "debian-13.limits.d.10-coredump-debian.conf"),
    ];
    let ubuntu = [fixture("limits", "ubuntu-24.04.limits.conf")];
    assert_eq!(hard_limit("core", &debian).as_deref(), Ok("unlimited"));
    assert_eq!(hard_limit("core", &ubuntu).as_deref(), Ok("unset"));
    assert_eq!(hard_limit("maxlogins", &debian).as_deref(), Ok("unset"));
}

#[test]
fn limits_lines() {
    for (item, text, want) in [
        ("core", "* hard core 0", "0"),
        ("core", "  *\tHARD  Core\t0  # none", "0"),
        ("core", "* - core 0", "0"),
        ("core", "* soft core 0", "unset"),
        ("core", "* other core 0", "unset"),
        ("core", "# * hard core 0", "unset"),
        (
            "core",
            "user hard core 0\n@group hard core 0\n%x hard core 0",
            "unset",
        ),
        ("core", "* hard core 1\n* hard core 0", "0"),
        ("core", "* hard core 5\nuser hard core 0", "5"),
        ("core", "* hard nofile 0", "unset"),
        ("core", "* hard core", "unset"),
        // A value that is no number is ignored, and the digits at its start count.
        ("core", "* hard core 5\n* hard core x", "5"),
        ("core", "* hard core 010k", "10"),
        ("core", "* hard core unlimited", "unlimited"),
        ("core", "* hard core Infinity", "unlimited"),
        ("core", "* hard core -1", "unlimited"),
        ("core", "* hard core -", "unlimited"),
        ("core", "* hard core 99999999999999999999", "unlimited"),
        (
            "fsize",
            "* hard fsize 9999999999999999999",
            "9999999999999999999",
        ),
        // These have no soft and hard value.
        ("maxlogins", "* soft maxlogins 10", "10"),
        ("maxlogins", "* x maxlogins 10", "10"),
        ("maxsyslogins", "* soft maxsyslogins 9", "9"),
        ("maxlogins", "* hard maxlogins unlimited", "unlimited"),
        // pam_limits counts the logins only for a limit above 0, and refuses each login for 0.
        ("maxlogins", "* hard maxlogins -5", "unlimited"),
        ("maxsyslogins", "* hard maxsyslogins -2", "unlimited"),
        ("maxlogins", "* hard maxlogins -0", "0"),
        ("nice", "* hard nice -5", "-5"),
        ("nice", "* hard nice -1", "-1"),
        ("nice", "* hard nice unlimited", "unset"),
        // pam_limits knows no such item.
        ("coredump", "* hard coredump 0", "unset"),
    ] {
        let got = hard_limit(item, &[text]).unwrap();
        assert_eq!(got, want, "{text:?}");
        assert!(Fact::Limits.can_print(&got), "{got}");
    }
    assert!(hard_limit("core", &["* hard core -5"]).is_err());
    let main_then_drop_in = ["* hard core 1", "* hard core 0", "root hard core 7"];
    assert_eq!(hard_limit("core", &main_then_drop_in).as_deref(), Ok("0"));
    assert_eq!(hard_limit::<&str>("core", &[]).as_deref(), Ok("unset"));
}
