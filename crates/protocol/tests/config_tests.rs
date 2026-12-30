//! `config_value`: each syntax on the fixtures and on inline cases, with an expand function over a
//! map of files.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::config::{
    Include, MAX_INCLUDE_DEPTH, Texts, by_name, drop_ins, name_matches, value,
};
use protocol::tables::{CONFIG_FILES, CONFIG_KEYS, ConfigParser, config_file};

const TOKEN: &str = "seawall-fixture-secret";

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config")
}

fn fixture(name: &str) -> String {
    let path = folder().join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The files that an include line reaches, by the path, the pattern or the folders that it names.
type Files<'a> = HashMap<&'a str, Vec<String>>;

fn named(include: &Include) -> String {
    match include {
        Include::Rsyslog { path, .. }
        | Include::SshClient(path)
        | Include::Chrony(path)
        | Include::AuditdPlugins(path) => path.clone(),
        Include::ChronyFolders { folders, suffix } => format!("{} {suffix}", folders.join(" ")),
        Include::Aide {
            path, expression, ..
        } => match expression {
            Some(expression) => format!("{path} {expression}"),
            None => path.clone(),
        },
    }
}

/// The value of a key. It must have the form of the fact's value.
fn read_with(id: &str, key: &str, texts: &Texts, files: &Files) -> Result<String, ParseError> {
    let read = value(
        config_file(id).unwrap(),
        key,
        texts,
        &mut |include: &Include| {
            Ok(files
                .get(named(include).as_str())
                .cloned()
                .unwrap_or_default())
        },
    );
    if let Ok(value) = &read {
        assert!(Fact::ConfigValue.can_print(value), "{id} {key}: {value:?}");
    }
    read
}

/// The value of a key from the text of a main file that includes nothing.
fn read(id: &str, key: &str, main: &str) -> Result<String, ParseError> {
    let texts = Texts {
        main: Some(main.to_string()),
        ..Texts::default()
    };
    read_with(id, key, &texts, &Files::new())
}

/// Checks the value of a key for each main text. `None` is an error.
fn check(id: &str, key: &str, cases: &[(&str, Option<&str>)]) {
    for (main, want) in cases {
        let got = read(id, key, main).ok();
        assert_eq!(got.as_deref(), *want, "{id} {key}: {main:?}");
    }
}

fn with_drop_ins(main: &str, drop_ins: &[&str]) -> Texts {
    Texts {
        main: Some(main.to_string()),
        drop_ins: drop_ins.iter().map(|t| t.to_string()).collect(),
        aide_version: None,
    }
}

// --- The fixtures -----------------------------------------------------------------------------

/// The main file, the drop-ins and the included files of a machine's fixtures.
fn machine(id: &str, machine: &str) -> (Texts, Files<'static>) {
    let main = |name: &str| Some(fixture(&format!("{machine}.{name}")));
    let text = |name: &str| fixture(&format!("{machine}.{name}"));
    let mut files = Files::new();
    let mut drop_ins = Vec::new();
    let main = match id {
        "login_defs" => main("login.defs"),
        "useradd_defaults" => main("useradd"),
        "faillock" => main("faillock.conf"),
        "auditd" => main("auditd.conf"),
        "timesyncd" => main("timesyncd.conf"),
        "journald" => {
            drop_ins.push(text("journald.conf.d.syslog.conf"));
            main("journald.conf")
        }
        "rsyslog" => {
            if machine.starts_with("ubuntu") {
                files.insert(
                    "/etc/rsyslog.d/*.conf",
                    vec![
                        text("rsyslog.d.20-ufw.conf"),
                        text("rsyslog.d.21-cloudinit.conf"),
                        text("rsyslog.d.50-default.conf"),
                    ],
                );
            }
            main("rsyslog.conf")
        }
        "ssh_client" => {
            // The systemd of Debian 12 is from before this drop-in.
            if machine == "debian-13" {
                files.insert(
                    "/etc/ssh/ssh_config.d/*.conf",
                    vec![text("ssh_config.d.20-systemd-ssh-proxy.conf")],
                );
            }
            main("ssh_config")
        }
        _ => None,
    };
    let texts = Texts {
        main,
        drop_ins,
        aide_version: None,
    };
    (texts, files)
}

#[test]
fn the_default_machines() {
    let cases = [
        ("login_defs", "ENCRYPT_METHOD", ["YESCRYPT", "SHA512"]),
        ("login_defs", "PASS_MAX_DAYS", ["99999", "99999"]),
        ("login_defs", "PASS_MIN_DAYS", ["0", "0"]),
        ("login_defs", "PASS_WARN_AGE", ["7", "7"]),
        ("login_defs", "UMASK", ["unset", "022"]),
        ("useradd_defaults", "INACTIVE", ["unset", "unset"]),
        ("faillock", "deny", ["unset", "unset"]),
        ("faillock", "audit", ["unset", "unset"]),
        ("journald", "Storage", ["unset", "unset"]),
        ("journald", "ForwardToSyslog", ["yes", "yes"]),
        ("coredump", "Storage", ["unset", "unset"]),
        ("timesyncd", "NTP", ["unset", "unset"]),
        ("auditd", "admin_space_left", ["50", "50"]),
        ("auditd", "admin_space_left_action", ["suspend", "suspend"]),
        ("auditd", "disk_error_action", ["suspend", "suspend"]),
        ("auditd", "disk_full_action", ["suspend", "suspend"]),
        ("auditd", "local_events", ["yes", "yes"]),
        (
            "auditd",
            "log_file",
            ["/var/log/audit/audit.log", "/var/log/audit/audit.log"],
        ),
        ("auditd", "max_log_file", ["8", "8"]),
        ("auditd", "max_log_file_action", ["rotate", "rotate"]),
        ("auditd", "num_logs", ["5", "5"]),
        ("auditd", "space_left", ["75", "75"]),
        ("auditd", "space_left_action", ["syslog", "syslog"]),
        ("auditd", "write_logs", ["yes", "yes"]),
        ("rsyslog", "$FileCreateMode", ["0640", "0640"]),
        ("rsyslog", "input_imtcp", ["unset", "unset"]),
        ("rsyslog", "input_imudp", ["unset", "unset"]),
        ("rsyslog", "input_imptcp", ["unset", "unset"]),
        ("rsyslog", "input_imrelp", ["unset", "unset"]),
        ("rsyslog", "input_imgssapi", ["unset", "unset"]),
        ("rsyslog", "input_imdtls", ["unset", "unset"]),
        ("rsyslog", "input_imczmq", ["unset", "unset"]),
        ("rsyslog", "action_forward", ["unset", "unset"]),
        ("ssh_client", "Ciphers", ["unset", "unset"]),
        ("ssh_client", "MACs", ["unset", "unset"]),
    ];
    for (id, key, want) in cases {
        for (name, want) in ["debian-13", "ubuntu-24.04"].into_iter().zip(want) {
            let (texts, files) = machine(id, name);
            let got = read_with(id, key, &texts, &files);
            assert_eq!(got.as_deref(), Ok(want), "{name} {id} {key}");
        }
    }
}

/// The packaged main file ends with `$IncludeConfig /etc/rsyslog.d/*.conf`, whose `/*` starts no
/// comment.
#[test]
fn an_input_and_a_forward_after_the_packaged_rsyslog_file() {
    for name in ["debian-13", "ubuntu-24.04"] {
        let (texts, mut files) = machine("rsyslog", name);
        let included = files.entry("/etc/rsyslog.d/*.conf").or_default();
        included.push(fixture("made.rsyslog.d.listen.conf"));
        included.push(fixture("made.rsyslog.d.forward.conf"));
        for (key, want) in [
            ("input_imtcp", "present"),
            ("input_imudp", "unset"),
            ("action_forward", "present"),
            ("$FileCreateMode", "0640"),
        ] {
            let got = read_with("rsyslog", key, &texts, &files);
            assert_eq!(got.as_deref(), Ok(want), "{name} {key}");
        }
    }
}

#[test]
fn the_files_that_the_images_do_not_have() {
    let texts = |main: &str, drop_ins: &[&str]| Texts {
        main: Some(fixture(main)),
        drop_ins: drop_ins.iter().map(|name| fixture(name)).collect(),
        aide_version: None,
    };
    let chrony = Files::from([
        (
            "/etc/chrony/conf.d .conf",
            vec![fixture("made.chrony.conf.d.10-user.conf")],
        ),
        (
            "/etc/chrony/sources.d .sources",
            vec![fixture("made.chrony.sources.d.site.sources")],
        ),
    ]);
    let aide = Files::from([(
        "/etc/aide/aide.conf.d ^[a-zA-Z0-9_-]+$",
        vec![fixture("made.aide.conf.d.audit_tools")],
    )]);
    let none = Files::new();
    let pwquality = texts(
        "made.pwquality.conf",
        &["made.pwquality.conf.d.50-local.conf"],
    );
    let coredump = texts("made.coredump.conf", &[]);
    let upload = texts("made.journal-upload.conf", &[]);
    for (id, key, texts, files, want) in [
        ("pwquality", "minlen", &pwquality, &none, "14"),
        ("pwquality", "minclass", &pwquality, &none, "3"),
        ("pwquality", "dcredit", &pwquality, &none, "-1"),
        (
            "pwquality",
            "enforce_for_root",
            &pwquality,
            &none,
            "present",
        ),
        ("pwquality", "difok", &pwquality, &none, "unset"),
        ("coredump", "Storage", &coredump, &none, "none"),
        (
            "journal_upload",
            "URL",
            &upload,
            &none,
            "https://<blanked>@logs.example.com:19532",
        ),
        (
            "chrony",
            "server",
            &texts("made.chrony.conf", &[]),
            &chrony,
            "2.debian.pool.ntp.org ntp1.example.com",
        ),
        (
            "chrony",
            "user",
            &texts("made.chrony.conf", &[]),
            &chrony,
            "_chrony",
        ),
        (
            "chrony",
            "maxpoll",
            &texts("made.chrony.conf", &[]),
            &chrony,
            "10",
        ),
        (
            "aide",
            "/usr/sbin/auditctl",
            &texts("made.aide.conf", &[]),
            &aide,
            "present",
        ),
    ] {
        let got = read_with(id, key, texts, files);
        assert_eq!(got.as_deref(), Ok(want), "{id} {key}");
    }
}

/// Every fixture holds a fake secret, and no value and no error of any key on any fixture holds one.
#[test]
fn fixtures_hold_no_secret_in_any_output() {
    let mut files = 0;
    for entry in fs::read_dir(folder()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let text = fixture(&name);
        assert!(text.contains(TOKEN), "{name} holds no {TOKEN}");
        for (id, key) in CONFIG_KEYS {
            let out = match read(id, key, &text) {
                Ok(value) => value,
                Err(e) => e.to_string(),
            };
            assert!(!out.contains(TOKEN), "{name} as {id} {key}: {out}");
        }
        files += 1;
    }
    assert!(files >= 30, "{files} fixture files");
}

#[test]
fn every_key_is_unset_without_a_file() {
    for (id, key) in CONFIG_KEYS {
        let got = read_with(id, key, &Texts::default(), &Files::new());
        assert_eq!(got.as_deref(), Ok("unset"), "{id} {key}");
    }
    for file in CONFIG_FILES
        .iter()
        .filter(|f| f.parser == ConfigParser::NoKey)
    {
        assert!(read(file.id, "core", "core 1").is_err(), "{}", file.id);
    }
}

// --- The files of a folder ---------------------------------------------------------------------

#[test]
fn files_are_sorted_by_name_and_the_first_folder_wins() {
    let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let folders = [
        ("/etc/a", names(&["20.conf", "x.sources", "conf"])),
        ("/run/a/", names(&["10.conf", "20.conf", "30.conf"])),
        ("/usr/a", names(&["05.conf", "30.conf"])),
    ];
    assert_eq!(
        by_name(&folders, ".conf"),
        [
            "/usr/a/05.conf",
            "/run/a/10.conf",
            "/etc/a/20.conf",
            "/run/a/30.conf"
        ]
    );
    assert_eq!(by_name(&folders, ".sources"), ["/etc/a/x.sources"]);
    assert!(by_name(&[], ".conf").is_empty());
}

/// libpwquality lists its folder itself and takes a hidden file. The others match `*.conf`.
#[test]
fn hidden_drop_ins() {
    let names = [".conf", ".a.conf", "b.conf", "c.conf.conf", "d.conf.bak"];
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let listed = |id: &str| drop_ins(config_file(id).unwrap(), &[("/d", names.clone())]);
    assert_eq!(listed("pwquality"), ["/d/.a.conf", "/d/.conf", "/d/b.conf"]);
    for id in ["journald", "limits"] {
        assert_eq!(listed(id), ["/d/b.conf", "/d/c.conf.conf"], "{id}");
    }
}

// --- The simple syntaxes -----------------------------------------------------------------------

#[test]
fn login_defs() {
    check(
        "login_defs",
        "PASS_MAX_DAYS",
        &[
            ("PASS_MAX_DAYS 90", Some("90")),
            ("  PASS_MAX_DAYS\t\t90  \n", Some("90")),
            ("PASS_MAX_DAYS \"90\"", Some("90")),
            ("PASS_MAX_DAYS 90\nPASS_MAX_DAYS 30", Some("30")),
            ("PASS_MAX_DAYS -1", Some("-1")),
            ("#PASS_MAX_DAYS 90\n # PASS_MAX_DAYS 91", Some("unset")),
            ("pass_max_days 90", Some("unset")),
            ("PASS_MAX_DAYS_X 90", Some("unset")),
            // A comment does not end a line, so this is no number to the program.
            ("PASS_MAX_DAYS 90 # days", Some("90 # days")),
            // The program reads these as octal and as hexadecimal.
            ("PASS_MAX_DAYS 0365", None),
            ("PASS_MAX_DAYS 0x10", None),
            // A name alone is ignored, and an empty value sets the default.
            ("PASS_MAX_DAYS", Some("unset")),
            ("PASS_MAX_DAYS 90\nPASS_MAX_DAYS  ", Some("90")),
            ("PASS_MAX_DAYS 90\nPASS_MAX_DAYS \"\"", Some("unset")),
        ],
    );
    check(
        "login_defs",
        "UMASK",
        &[
            ("UMASK 027", Some("027")),
            ("UMASK\t\"077\" x", Some("077")),
            ("UMASK 0027", Some("027")),
            ("UMASK 00077", Some("077")),
            ("UMASK 0", Some("000")),
            // The programs that read the key do not agree on these numbers.
            ("UMASK 27", Some("27")),
            ("UMASK 0x17", Some("0x17")),
            ("UMASK 01027", Some("01027")),
        ],
    );
    check(
        "login_defs",
        "ENCRYPT_METHOD",
        &[("ENCRYPT_METHOD yescrypt", Some("yescrypt"))],
    );
}

#[test]
fn useradd_defaults() {
    check(
        "useradd_defaults",
        "INACTIVE",
        &[
            ("INACTIVE=30", Some("30")),
            ("INACTIVE=-1", Some("-1")),
            ("INACTIVE=30\nINACTIVE=45", Some("45")),
            ("# INACTIVE=30", Some("unset")),
            (" INACTIVE=30", Some("unset")),
            ("INACTIVE =30", Some("unset")),
            // An empty value and one that is no number set the default.
            ("INACTIVE=30\nINACTIVE=", Some("unset")),
            ("INACTIVE=30\nINACTIVE=\"30\"", Some("unset")),
            ("INACTIVE=-5", Some("unset")),
            ("INACTIVE=030", None),
        ],
    );
}

#[test]
fn pwquality() {
    check(
        "pwquality",
        "minlen",
        &[
            ("minlen = 14", Some("14")),
            ("minlen=14", Some("14")),
            ("  MinLen 14 # characters", Some("14")),
            ("minlen = 8\nminlen = 14", Some("14")),
            ("minlen = +014", Some("14")),
            ("# minlen = 14", Some("unset")),
            ("minlen = 14\nbadwords = a b c", Some("14")),
            // The library stops at each of these lines.
            ("minlen =", None),
            ("minlen = 30\nminlen =", None),
            ("minlen = 14 characters", None),
            ("minlen == 14", None),
            ("minlen = 2147483648", None),
            ("minlen = 14\nunknown = 1", None),
            ("minlen = 14\ndifok = x", None),
        ],
    );
    check(
        "pwquality",
        "enforce_for_root",
        &[
            ("enforce_for_root", Some("present")),
            ("enforce_for_root =", Some("present")),
            ("enforce_for_root = 0", Some("present")),
            ("#enforce_for_root", Some("unset")),
        ],
    );
}

/// libpwquality reads the drop-ins before the main file, so the main file wins.
#[test]
fn the_pwquality_main_file_beats_its_drop_ins() {
    let read = |main: &str, drop_ins: &[&str]| {
        read_with(
            "pwquality",
            "minlen",
            &with_drop_ins(main, drop_ins),
            &Files::new(),
        )
        .unwrap()
    };
    assert_eq!(read("minlen = 8", &["minlen = 30"]), "8");
    assert_eq!(read("", &["minlen = 30"]), "30");
    assert_eq!(read("", &["minlen = 30", "minlen = 20"]), "20");
}

#[test]
fn faillock() {
    check(
        "faillock",
        "deny",
        &[
            ("deny = 5", Some("5")),
            ("deny=5", Some("5")),
            ("deny 5 # tries", Some("5")),
            ("deny = 5\ndeny = 3", Some("3")),
            ("deny = 5x", Some("5")),
            ("Deny = 5", Some("unset")),
            ("# deny = 5", Some("unset")),
            ("deny =", Some("unset")),
            ("deny = 5\ndeny =", Some("5")),
            ("deny = 5\ndeny = x", Some("5")),
            // The program turns these into another number.
            ("deny = -1", None),
            ("deny = 65536", None),
        ],
    );
    check(
        "faillock",
        "unlock_time",
        &[
            ("unlock_time = 900", Some("900")),
            ("unlock_time = never", Some("0")),
            ("unlock_time = 0", Some("0")),
            ("unlock_time = 900\nunlock_time = 604801", Some("900")),
            ("unlock_time = 604800", Some("604800")),
            ("unlock_time = 900\nunlock_time =", Some("900")),
        ],
    );
    check(
        "faillock",
        "fail_interval",
        &[
            ("fail_interval = 900", Some("900")),
            ("fail_interval = never", Some("unset")),
        ],
    );
    for key in ["audit", "even_deny_root"] {
        check(
            "faillock",
            key,
            &[
                (key, Some("present")),
                (&format!("{key} ="), Some("present")),
                (&format!("# {key}"), Some("unset")),
            ],
        );
    }
}

/// Checks the value of a key of `auditd.conf` for the lines of each case. auditd passes over a last line
/// without a line feed, so each one gets it.
fn check_auditd(key: &str, cases: &[(&str, Option<&str>)]) {
    for (lines, want) in cases {
        check("auditd", key, &[(&format!("{lines}\n"), *want)]);
    }
}

#[test]
fn auditd() {
    check_auditd(
        "space_left_action",
        &[
            ("space_left_action = SYSLOG", Some("syslog")),
            ("SPACE_LEFT_ACTION = email", Some("email")),
            ("space_left_action = exec /usr/local/bin/x", Some("exec")),
            (
                "space_left_action = email\nspace_left_action = halt",
                Some("halt"),
            ),
            ("#space_left_action = email", Some("unset")),
            // auditd does not start with any of these lines.
            ("space_left_action=email", None),
            ("space_left_action =", None),
            ("space_left_action = email\nspace_left_action =", None),
            ("space_left_action = email\nfreq", None),
            ("space_left_action = /bin/x", None),
            ("space_left_action = exec", None),
            ("space_left_action = exec x", None),
            ("space_left_action = halt\r", None),
            ("space_left_action = halt\n\r", None),
            // Also when the line is of another key, or of none.
            ("space_left_action = halt\nspace_left_actoin = halt", None),
            ("space_left_action = halt\nflush = x", None),
            ("space_left_action = halt\nfreq = 50 # x", None),
            ("space_left_action = halt\ndisk_error_action = rotate", None),
            ("space_left_action = halt\ndisk_full_action = email", None),
            ("space_left_action = halt\ntcp_max_per_addr = 1025", None),
            ("space_left_action = halt\ntcp_client_ports = 9-1", None),
            ("space_left_action = halt\naction_mail_acct = a@b", None),
            ("space_left_action = halt\naction_mail_acct = r", None),
            (
                "space_left_action = halt\nverify_email = no\naction_mail_acct = r",
                Some("halt"),
            ),
            // A group is a name or a number, and auditd reads only the digits at the start of a number.
            ("space_left_action = halt\nlog_group = adm\r", None),
            ("space_left_action = halt\nlog_group = 0\t", Some("halt")),
            // Two settings that auditd refuses together.
            ("space_left_action = halt\nflush = incremental", None),
            ("space_left_action = halt\nname_format = user", None),
            (
                "space_left_action = halt\nname_format = USER\nname = a",
                Some("halt"),
            ),
            (
                "space_left_action = halt\nspace_left = 50\nadmin_space_left = 50",
                None,
            ),
            (
                "space_left_action = halt\nspace_left = 5%\nadmin_space_left = 50",
                Some("halt"),
            ),
            // Only blanks are between two words. A tab is part of a word.
            ("space_left_action\t= email", None),
            ("space_left_action =\temail", None),
            ("\t# a comment", None),
            ("  # a comment", Some("unset")),
        ],
    );
    check_auditd(
        "max_log_file",
        &[
            ("max_log_file = 32", Some("32")),
            ("max_log_file = 032", Some("32")),
            ("max_log_file = 32M", None),
            ("max_log_file = 32 64", None),
            ("max_log_file =", None),
        ],
    );
    check_auditd(
        "max_log_file_action",
        &[
            ("max_log_file_action = KEEP_LOGS", Some("keep_logs")),
            ("max_log_file_action = rotate now", None),
        ],
    );
    check_auditd(
        "num_logs",
        &[
            ("num_logs = 005", Some("5")),
            ("num_logs = 999", Some("999")),
            // auditd does not start with more files.
            ("num_logs = 1000", None),
            ("num_logs = -1", None),
            ("num_logs = 5 6", None),
        ],
    );
    for key in ["admin_space_left", "space_left"] {
        check_auditd(
            key,
            &[
                (&format!("{key} = 050"), Some("50")),
                (&format!("{key} = 00%"), Some("0%")),
                (&format!("{key} = 99%"), Some("99%")),
                (&format!("{key} = 100%"), None),
                (&format!("{key} = %"), None),
                (&format!("{key} = 5 %"), None),
            ],
        );
    }
    check_auditd(
        "log_file",
        &[
            ("log_file = /srv/Audit/a.log", Some("/srv/Audit/a.log")),
            ("log_file = audit.log", None),
            ("log_file = /srv/a b.log", None),
        ],
    );
    // The last line that says something about the file counts, as in auditd.
    check_auditd(
        "write_logs",
        &[
            ("log_format = NOLOG", Some("no")),
            ("log_format = raw", Some("unset")),
            ("write_logs = yes\nlog_format = nolog", Some("no")),
            ("log_format = nolog\nwrite_logs = yes", Some("yes")),
        ],
    );
    for key in ["local_events", "write_logs"] {
        check_auditd(
            key,
            &[
                (&format!("{key} = NO"), Some("no")),
                (&format!("{key} = yes"), Some("yes")),
                (&format!("{key} = 0"), None),
                (&format!("{key} = no x"), None),
            ],
        );
    }
}

/// Each key of auditd 3.0.7 to 4.0.2, with a value that auditd takes.
#[test]
fn auditd_takes_each_of_its_keys() {
    const KEYS: &str = "\
local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_format = ENRICHED
log_group = adm
flush = INCREMENTAL_ASYNC
freq = 50
num_logs = 5
dispatcher = /sbin/audispd
name_format = NONE
name = a.example
disp_qos = lossy
max_log_file = 8
max_log_file_action = ROTATE
space_left = 75
space_left_action = SYSLOG
action_mail_acct = root
verify_email = yes
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
priority_boost = 4
tcp_listen_port = 60
tcp_listen_queue = 5
tcp_max_per_addr = 1
use_libwrap = yes
tcp_client_ports = 1024-65535
tcp_client_max_idle = 0
transport = TCP
enable_krb5 = no
krb5_principal = auditd
krb5_key_file = /etc/audit/audit.key
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
";
    let keys: HashSet<&str> = KEYS
        .lines()
        .filter_map(|line| line.split(' ').next())
        .collect();
    assert_eq!(keys.len(), 39);
    check("auditd", "space_left_action", &[(KEYS, Some("syslog"))]);
}

/// A line of `auditd.conf` that auditd passes over does not count, so the earlier value stays.
#[test]
fn auditd_passes_over_a_line() {
    for (key, earlier, later) in [
        ("admin_space_left", "50", "0"),
        ("admin_space_left_action", "ignore", "halt"),
        ("disk_error_action", "ignore", "halt"),
        ("disk_full_action", "ignore", "halt"),
        ("local_events", "no", "yes"),
        ("log_file", "/srv/a.log", "/srv/b.log"),
        ("max_log_file", "0", "8"),
        ("max_log_file_action", "ignore", "keep_logs"),
        ("num_logs", "0", "5"),
        ("space_left", "0", "75"),
        ("space_left_action", "ignore", "halt"),
        ("write_logs", "no", "yes"),
    ] {
        let first = format!("{key} = {earlier}\n");
        let line = format!("{key} = {later}");
        let long = |length: usize| format!("{key} = {later:>0$}", length - key.len() - 3);
        let comment = |length: usize| format!("#{}", "x".repeat(length - 1));
        let cases = [
            (format!("{first}{line}\n"), later),
            (format!("{first}{line}"), earlier),
            (line.clone(), "unset"),
            (format!("{first}{}\n", long(158)), later),
            (format!("{first}{}\n", long(159)), earlier),
            // The rest of a long line is no line of its own, and the next line counts again.
            (format!("{first}{}{line}\n", comment(159)), earlier),
            (format!("{first}{}\n{line}\n", comment(159)), later),
            // auditd does not see the line feed after a NUL, so it passes over the next line too.
            (format!("{first}# \0\n{line}\n"), earlier),
            (format!("{first}# \0\n\n{line}\n"), later),
        ];
        for (main, want) in cases {
            check("auditd", key, &[(&main, Some(want))]);
        }
    }
    // A last line that auditd would refuse does not count either.
    check("auditd", "num_logs", &[("num_logs = 5\nfreq", Some("5"))]);
}

/// A server that sends its records to another host needs no file of its own. Each case is the text of
/// one plugin file, and whether auditd starts that plugin.
#[test]
fn auditd_without_a_file() {
    const REMOTE: &str = "\n# a comment\nactive = yes\ndirection = out\npath = /sbin/audisp-remote\ntype = always\nargs = a b c\nformat = string\n";
    const AF_UNIX: &str = "active = yes\ndirection = out\npath = builtin_af_unix\ntype = builtin \nargs = 0640 /var/run/audispd_events\nformat = string\n";
    let long = |length: usize| format!("active = {:>1$}\n", "yes", length - 9);
    let texts = |main: &str| Texts {
        main: Some(main.to_string()),
        ..Texts::default()
    };
    let cases = [
        (REMOTE.to_string(), "sent"),
        (
            REMOTE.replace("active", "ACTIVE").replace("yes", "Yes"),
            "sent",
        ),
        (REMOTE.replace("yes", "no"), "no"),
        (format!("{REMOTE}active = no\n"), "no"),
        // auditd skips a file with a line that it refuses, and one that names no program.
        (REMOTE.replace("active =", "active="), "no"),
        (REMOTE.replace("active =", "active\t="), "no"),
        (REMOTE.replace("= yes", "= yes x"), "no"),
        (format!("{REMOTE}other = x\n"), "no"),
        ("active = yes\n".to_string(), "no"),
        (String::new(), "no"),
        // It also skips one with a value that it does not know, or a path with a short folder.
        (REMOTE.replace("= out", "= in"), "no"),
        (REMOTE.replace("= out", "= OUT"), "sent"),
        (REMOTE.replace("= always", "= once"), "no"),
        (REMOTE.replace("= always", "= Always"), "sent"),
        (REMOTE.replace("= string", "= text"), "no"),
        (REMOTE.replace("= string", "= Binary"), "sent"),
        (REMOTE.replace("/sbin/audisp-remote", "audisp-remote"), "no"),
        (REMOTE.replace("/sbin/audisp-remote", "/opt/"), "no"),
        (REMOTE.replace("/sbin/audisp-remote", "/ab//b"), "no"),
        (REMOTE.replace("/sbin/audisp-remote", "/opt/x"), "sent"),
        // The packages of Debian 12 and Ubuntu 22.04 have a plugin inside auditd, and those versions
        // start no other of this type.
        (AF_UNIX.to_string(), "sent"),
        (AF_UNIX.replace("builtin_af_unix", "builtin_other"), "no"),
        (
            AF_UNIX.replace("builtin_af_unix", "/sbin/audisp-remote"),
            "no",
        ),
        (AF_UNIX.replace("= builtin ", "= always "), "no"),
        // It passes over a last line without a line feed, and over a line of more than 158 bytes.
        (REMOTE.replace("yes", "no") + "active = yes", "no"),
        (REMOTE.replace("yes", "no") + &long(158), "sent"),
        (REMOTE.replace("yes", "no") + &long(159), "no"),
    ];
    for (plugin, want) in cases {
        for (main, folder) in [
            ("write_logs = no\n", "/etc/audit/plugins.d"),
            (
                "plugin_dir = /srv/Plugins\nlog_format = NOLOG\n",
                "/srv/Plugins",
            ),
        ] {
            let files = Files::from([(folder, vec!["active = no\n".to_string(), plugin.clone()])]);
            let got = read_with("auditd", "write_logs", &texts(main), &files);
            assert_eq!(got.as_deref(), Ok(want), "{main:?} {plugin:?}");
        }
    }
    // Nothing fills a disk, so its limits and actions do not count, also when they are not set.
    let main = texts("write_logs = no\nspace_left = 0\nlog_file = /srv/a.log\nnum_logs = 3\n");
    for (key, want) in [
        ("admin_space_left", "unused"),
        ("admin_space_left_action", "unused"),
        ("disk_error_action", "unused"),
        ("disk_full_action", "unused"),
        ("log_file", "unused"),
        ("max_log_file_action", "unused"),
        ("space_left", "unused"),
        ("space_left_action", "unused"),
        ("num_logs", "3"),
        ("max_log_file", "unset"),
        ("local_events", "unset"),
    ] {
        let got = read_with("auditd", key, &main, &Files::new());
        assert_eq!(got.as_deref(), Ok(want), "{key}");
    }
}

// --- systemd ----------------------------------------------------------------------------------

#[test]
fn systemd_lines() {
    check(
        "journald",
        "Storage",
        &[
            ("[Journal]\nStorage=persistent", Some("persistent")),
            ("[Journal]\n  Storage = persistent  ", Some("persistent")),
            ("\u{feff}[Journal]\nStorage=none", Some("none")),
            ("[Journal]\nStorage=volatile\nStorage=auto", Some("auto")),
            ("Storage=persistent", Some("unset")),
            ("[Other]\nStorage=persistent", Some("unset")),
            ("[Journal]\n[Other]\nStorage=none\n[Journal]", Some("unset")),
            ("[Journal]\n#Storage=none\n;Storage=none", Some("unset")),
            ("[Journal]\nstorage=none", Some("unset")),
            ("[Journal]\nStorage=\\\n# note\nnone", Some("none")),
            ("[Journal]\nSeal=x \\\nStorage=none", Some("unset")),
            // An empty or unknown value keeps the earlier one.
            ("[Journal]\nStorage=none\nStorage=", Some("none")),
            ("[Journal]\nStorage=none\nStorage=disk", Some("none")),
            ("[Journal]\nStorage=", Some("unset")),
            ("[Journal\nStorage=none", None),
        ],
    );
    check(
        "coredump",
        "Storage",
        &[
            ("[Coredump]\nStorage=none", Some("none")),
            ("[Coredump]\nStorage=external\nStorage=", Some("external")),
            ("[Coredump]\nStorage=volatile", Some("unset")),
        ],
    );
}

#[test]
fn systemd_values() {
    for on in ["1", "yes", "Y", "TRUE", "t", "on"] {
        let text = format!("[Journal]\nCompress={on}\nForwardToSyslog={on}");
        check("journald", "Compress", &[(&text, Some("yes"))]);
        check("journald", "ForwardToSyslog", &[(&text, Some("yes"))]);
    }
    for off in ["0", "no", "N", "False", "f", "off"] {
        let text = format!("[Journal]\nCompress={off}\nForwardToSyslog={off}");
        check("journald", "Compress", &[(&text, Some("no"))]);
        check("journald", "ForwardToSyslog", &[(&text, Some("no"))]);
    }
    check(
        "journald",
        "Compress",
        &[
            ("[Journal]\nCompress=no\nCompress=", Some("yes")),
            ("[Journal]\nCompress=1K", Some("1K")),
            ("[Journal]\nCompress=no\nCompress=maybe", Some("no")),
            // systemd takes several parts, from the largest unit to the smallest.
            ("[Journal]\nCompress=no\nCompress=1G 500M", Some("1G 500M")),
            (
                "[Journal]\nCompress=no\nCompress=1G500M 3",
                Some("1G500M 3"),
            ),
            ("[Journal]\nCompress=no\nCompress=10.M", Some("10.M")),
            ("[Journal]\nCompress=no\nCompress=+5K", Some("+5K")),
            ("[Journal]\nCompress=no\nCompress=500M 1G", Some("no")),
            ("[Journal]\nCompress=no\nCompress=1 5", Some("no")),
            ("[Journal]\nCompress=no\nCompress=1G x", Some("no")),
        ],
    );
    check(
        "journald",
        "ForwardToSyslog",
        &[
            (
                "[Journal]\nForwardToSyslog=no\nForwardToSyslog=",
                Some("no"),
            ),
            ("[Journal]\nForwardToSyslog=", Some("unset")),
        ],
    );
    check(
        "timesyncd",
        "NTP",
        &[
            (
                "[Time]\nNTP=a.example  b.example\nNTP=c.example",
                Some("a.example b.example c.example"),
            ),
            (
                "[Time]\nNTP=a.example\nNTP=\nNTP=c.example",
                Some("c.example"),
            ),
            ("[Time]\nNTP=a.example\nNTP=", Some("unset")),
            ("[Time]\nFallbackNTP=a.example", Some("unset")),
        ],
    );
}

#[test]
fn the_secrets_of_a_url_are_blanked() {
    for (url, want) in [
        (
            "https://logs.example.com:19532",
            "https://logs.example.com:19532",
        ),
        (
            "https://user@logs.example.com",
            "https://<blanked>@logs.example.com",
        ),
        (
            "https://user:pw@logs.example.com/x",
            "https://<blanked>@logs.example.com/<blanked>",
        ),
        // The text after the last `@` can be the host or a secret, so no host prints.
        ("https://user:p/w@logs.example.com", "https://<blanked>"),
        (
            "https://logs.example.com/?user=a@b&token=x",
            "https://<blanked>",
        ),
        ("https://logs.example.com/ingest/@x", "https://<blanked>"),
        ("https://user:pw@logs.example.com/x@y", "https://<blanked>"),
        ("https://logs.example.com?a@x", "https://<blanked>"),
        ("https://logs.example.com#a@x", "https://<blanked>"),
        ("user:pw@logs.example.com", "<blanked>@logs.example.com"),
        ("https://user:p://w@logs.example.com", "https://<blanked>"),
        ("user:p://w@logs.example.com", "<blanked>"),
        // Only the last `@` in front of the host ends the password.
        (
            "https://user:p@w@logs.example.com",
            "https://<blanked>@logs.example.com",
        ),
        ("https://logs.example.com/", "https://logs.example.com/"),
        (
            "https://logs.example.com:19532/ingest/token",
            "https://logs.example.com:19532/<blanked>",
        ),
        (
            "https://logs.example.com/?token=x",
            "https://logs.example.com/<blanked>",
        ),
        (
            "https://logs.example.com?token=x",
            "https://logs.example.com?<blanked>",
        ),
        (
            "https://logs.example.com#x",
            "https://logs.example.com#<blanked>",
        ),
        (
            "logs.example.com/token?u=http://x",
            "logs.example.com/<blanked>",
        ),
        ("http:/token", "http:/<blanked>"),
    ] {
        let text = format!("[Upload]\nURL={url}");
        check("journal_upload", "URL", &[(&text, Some(want))]);
    }
    check(
        "journal_upload",
        "URL",
        &[(
            "[Upload]\nURL=https://logs.example.com\nURL=",
            Some("unset"),
        )],
    );
}

#[test]
fn a_systemd_drop_in_beats_the_main_file_and_a_later_one_the_earlier() {
    let texts = with_drop_ins(
        "[Journal]\nStorage=auto",
        &[
            "[Journal]\nStorage=volatile",
            "[Journal]\nStorage=persistent",
        ],
    );
    let got = read_with("journald", "Storage", &texts, &Files::new());
    assert_eq!(got.as_deref(), Ok("persistent"));
}

// --- chrony -----------------------------------------------------------------------------------

#[test]
fn chrony_lines() {
    check(
        "chrony",
        "server",
        &[
            (
                "server b.example iburst\nPOOL a.example\n peer  c.example",
                Some("a.example b.example c.example"),
            ),
            (
                "! server a\n; server b\n# server c\n% server d",
                Some("unset"),
            ),
            ("server", None),
            ("server a.example\nserver", None),
        ],
    );
    check(
        "chrony",
        "maxpoll",
        &[
            ("server a", Some("unset")),
            ("server a maxpoll 9", Some("9")),
            ("server a maxpoll 9\nserver b", Some("10")),
            ("server a MaxPoll 9\npool b maxpoll 12 iburst", Some("12")),
            ("server a maxpoll 9 maxpoll 8", Some("8")),
            ("server a maxpoll", None),
            ("server a maxpoll x", None),
            // chrony raises a maxpoll below minpoll, also its default of 10.
            ("server a minpoll 12", Some("12")),
            ("server a MinPoll 12 maxpoll 10", Some("12")),
            ("server a minpoll 6", Some("unset")),
            ("server a minpoll x", None),
            ("maxpoll 9", Some("unset")),
        ],
    );
    check(
        "chrony",
        "user",
        &[
            ("user root", Some("root")),
            ("user root\nUser _chrony", Some("_chrony")),
            ("user", None),
            ("user root\nuser", None),
            ("user a b", None),
        ],
    );
}

#[test]
fn chrony_includes() {
    let files = Files::from([
        (
            "/etc/chrony/x/*.conf",
            vec!["server x maxpoll 6\nuser first".to_string()],
        ),
        (
            "/a /b .conf",
            vec!["server c1".to_string(), "server c2".to_string()],
        ),
        (
            "/s .sources",
            // A line that chrony cannot read is skipped, and so is a last line with no line feed.
            vec!["server s1 maxpoll 12\nserver s2 maxpoll x\nuser ignored\nserver s3".to_string()],
        ),
    ]);
    let main = "include /etc/chrony/x/*.conf\nconfdir /a /b\nsourcedir /s\nuser last";
    let texts = with_drop_ins(main, &[]);
    for (key, want) in [
        ("server", "c1 c2 s1 x"),
        ("maxpoll", "12"),
        ("user", "last"),
    ] {
        let got = read_with("chrony", key, &texts, &files);
        assert_eq!(got.as_deref(), Ok(want), "{key}");
    }
    let many = format!("confdir {}", "/d ".repeat(11));
    check(
        "chrony",
        "user",
        &[
            ("confdir", None),
            ("sourcedir", None),
            (&many, None),
            ("include", None),
            ("include /a /b", None),
        ],
    );
}

// --- The SSH client ----------------------------------------------------------------------------

#[test]
fn ssh_client_blocks() {
    check(
        "ssh_client",
        "Ciphers",
        &[
            ("Ciphers aes256-ctr", Some("aes256-ctr")),
            ("  ciphers=aes256-ctr", Some("aes256-ctr")),
            (
                "Ciphers = \"aes256-ctr,aes128-ctr\" # two",
                Some("aes256-ctr,aes128-ctr"),
            ),
            ("Ciphers a\nCiphers b", Some("a")),
            ("Host foo\nCiphers a\nHost *\nCiphers b", Some("b")),
            ("Host foo *\nCiphers a", Some("a")),
            ("Host * !foo\nCiphers a", Some("unset")),
            ("Match all\nCiphers a", Some("a")),
            ("Match host foo\nCiphers a\nMatch ALL\nCiphers b", Some("b")),
            ("Match final all\nCiphers a", Some("unset")),
            ("#Ciphers a", Some("unset")),
            // A prefix changes the default list, and holds for every item.
            ("Ciphers +3des-cbc", Some("default,3des-cbc")),
            (
                "Ciphers +3des-cbc,aes128-cbc",
                Some("default,3des-cbc,aes128-cbc"),
            ),
            (
                "Ciphers ^3des-cbc,aes128-cbc",
                Some("3des-cbc,aes128-cbc,default"),
            ),
            ("Ciphers -aes128-ctr", Some("default,-aes128-ctr")),
            (
                "Ciphers -aes128-cbc,3des-*",
                Some("default,-aes128-cbc,-3des-*"),
            ),
            ("Ciphers -a\nCiphers b", Some("default,-a")),
            // ssh does not start with any of these lines.
            ("Ciphers", None),
            ("Ciphers=", None),
            ("Ciphers \"\"", None),
            ("Ciphers +", None),
            ("Ciphers ^", None),
            ("Ciphers a\nCiphers", None),
            ("Ciphers a b", None),
            ("Ciphers \"a", None),
        ],
    );
    check(
        "ssh_client",
        "MACs",
        &[
            ("macs hmac-sha2-256", Some("hmac-sha2-256")),
            ("MACs \"\"", None),
        ],
    );
}

#[test]
fn ssh_client_includes() {
    let files = Files::from([
        (
            "/etc/ssh/x.conf",
            vec!["Host foo\nCiphers x\nHost *\nCiphers y".to_string()],
        ),
        ("/a", vec!["Host foo".to_string()]),
    ]);
    for (main, want) in [
        ("Include x.conf\nCiphers main", Some("y")),
        ("Ciphers main\nInclude /etc/ssh/x.conf", Some("main")),
        // In the block of another host, nothing in the file holds for every host.
        ("Host bar\nInclude x.conf", Some("unset")),
        // A block of the included file ends with the file.
        ("Include /a\nCiphers main", Some("main")),
        ("Include /none /etc/ssh/x.conf", Some("y")),
        ("Include ~/x.conf", None),
        ("Include /etc/%h.conf", None),
        ("Include ${HOME}/x", None),
    ] {
        let got = read_with("ssh_client", "Ciphers", &with_drop_ins(main, &[]), &files);
        assert_eq!(got.ok().as_deref(), want, "{main:?}");
    }
}

/// The drop-ins that range/plants.toml writes to `/etc/ssh/ssh_config.d`, on the files of each
/// image: a comment leaves the key unset, and a list is the value.
#[test]
fn the_ssh_client_drop_ins_of_the_range() {
    let ciphers = "aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com";
    let macs =
        "hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com";
    for name in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
        // No release sets a list, so the default machines have the finding.
        for key in ["Ciphers", "MACs"] {
            let (texts, files) = machine("ssh_client", name);
            let got = read_with("ssh_client", key, &texts, &files);
            assert_eq!(got.as_deref(), Ok("unset"), "{name} {key}");
        }
        for (key, list) in [("Ciphers", ciphers), ("MACs", macs)] {
            for (text, want) in [
                (format!("# Seawall range: no {key} line.\n"), "unset"),
                (format!("{key} {list}\n"), list),
            ] {
                let (texts, mut files) = machine("ssh_client", name);
                let included = files.entry("/etc/ssh/ssh_config.d/*.conf").or_default();
                // Before 20-systemd-ssh-proxy.conf of Debian, as the names sort.
                assert_eq!(included.len(), usize::from(name == "debian-13"));
                included.insert(0, text);
                let got = read_with("ssh_client", key, &texts, &files);
                assert_eq!(got.as_deref(), Ok(want), "{name} {key}");
            }
        }
    }
}

// --- aide -------------------------------------------------------------------------------------

#[test]
fn aide_selection_lines() {
    check(
        "aide",
        "/usr/sbin/auditctl",
        &[
            ("/usr/sbin/auditctl p+i", Some("present")),
            (" /usr/sbin/auditctl$ p+i", Some("present")),
            ("=/usr/sbin/auditctl p+i", Some("present")),
            ("/usr/sbin/auditctl f p+i", Some("present")),
            ("#/usr/sbin/auditctl p+i", Some("unset")),
            ("!/usr/sbin/auditctl", Some("unset")),
            ("-/usr/sbin/auditctl", Some("unset")),
            ("/usr/sbin/auditctl", Some("unset")),
            ("/usr/sbin p+i", Some("unset")),
            ("/usr/sbin/auditctl2 p+i", Some("unset")),
            ("/usr/sbin/audit.* p+i", Some("unset")),
            ("@@define D /usr/sbin\n@@{D}/auditctl p+i", Some("unset")),
            (
                "@@if defined X\n/usr/sbin/auditctl p+i\n@@endif",
                Some("unset"),
            ),
            (
                "@@ifdef X\n@@else\n/usr/sbin/auditctl p+i\n@@endif",
                Some("unset"),
            ),
            (
                "@@ifdef X\n@@endif\n/usr/sbin/auditctl p+i",
                Some("present"),
            ),
            ("@@endif", None),
        ],
    );
}

#[test]
fn aide_includes() {
    let selection = "/usr/sbin/auditctl p+i\n".to_string();
    let files = Files::from([
        ("/etc/aide/one", vec![selection.clone()]),
        ("/etc/aide/a b", vec![selection.clone()]),
        ("/etc/aide/script", vec![format!("#!/bin/sh\n{selection}")]),
        ("/etc/aide/d ^[a-z]+$", vec![String::new(), selection]),
    ]);
    for (main, want) in [
        ("@@include /etc/aide/one", Some("present")),
        ("@@include /etc/aide/a\\ b", Some("present")),
        ("@@x_include /etc/aide/d ^[a-z]+$", Some("present")),
        // The expand function leaves out a file that aide runs. In any other, `#!` is a comment.
        ("@@include /etc/aide/script", Some("present")),
        ("@@x_include /etc/aide/script", Some("present")),
        // The paths of the files stand under the prefix.
        ("@@include /etc/aide/d ^[a-z]+$ /srv", Some("unset")),
        ("@@ifdef X\n@@include /etc/aide/one\n@@endif", Some("unset")),
        ("@@include /etc/aide/@@{NAME}", None),
    ] {
        let got = read_with(
            "aide",
            "/usr/sbin/auditctl",
            &with_drop_ins(main, &[]),
            &files,
        );
        assert_eq!(got.ok().as_deref(), want, "{main:?}");
    }
}

const SELECTION: &str = "/usr/sbin/auditctl$ p+i";

/// Checks the value for the selection line with each text, before it and after it.
fn check_exclusions(cases: &[&str], want: &str) {
    for lines in cases {
        for main in [
            format!("{lines}\n{SELECTION}"),
            format!("{SELECTION}\n{lines}"),
        ] {
            let got = read("aide", "/usr/sbin/auditctl", &main);
            assert_eq!(got.as_deref(), Ok(want), "{main:?}");
        }
    }
}

/// aide drops a path when an exclusion matches it or, in an old or unknown release, a folder above
/// it, wherever the line stands.
#[test]
fn an_aide_exclusion_that_can_match_the_path() {
    check_exclusions(
        &[
            "!/usr/sbin/auditctl$",
            "-/usr/sbin/auditctl$",
            " \t !/usr/sbin/auditctl$",
            "!/usr/sbin/auditctl$\r",
            // A folder above it, and an expression with no end.
            "!/usr$",
            "-/usr/sbin$",
            "!/usr/sb",
            "!/",
            "-/$",
            // The restriction does not count.
            "!/usr/sbin/auditctl$ d",
            // The lines of a condition.
            "@@if defined X\n!/usr/sbin\n@@endif",
            "@@ifdef X\n@@else\n!/usr/sbin\n@@endif",
            // The forms of an expression.
            "!/usr/s.*/audit[a-d]tl$",
            "!/usr/s?x*b+in/",
            "!/usr/sbin/audit[^d]tl$",
            "!/usr/sbin/audit[[:alpha:]]tl$",
            "!/usr/sbin/audit[\\w]tl$",
            "!/usr/sbin/audit[+-\\]a-z]tl$",
            "!/usr/sbin/audit[+-[a-c]tl$",
            "!/(usr/)?sbin/auditctl$",
            "!/(opt|usr(/local)?)/sbin/auditctl$",
            "!/([)]|usr)/sbin/auditctl$",
            "!/usr/sbin/audit.{3}$",
            "!/usr/sbin/audit.{1,}+$",
            "!/usr/sbin/audit.{2,3}?$",
            "!/usr^/sbin$/auditctl",
            "!/usr/sbin/auditctl\\.{0}$",
            // Forms that can match everything.
            "!/srv|/usr",
            "!/srv/(?i)x",
            "!/srv/(a(?#()b)",
            "!/srv/(*ACCEPT)x",
            "!/srv/\\d",
            "!/srv/(\\Q)\\E)",
            "!/srv/(\\c))",
            "!/srv/[\\c]]",
            "!/srv/[@@{X}]",
            "!/srv/[\\Q]\\E]",
            "!/srv/(a",
            "!/srv/a)",
            "!/srv/[a",
            "!/srv/[[:alpha]",
            "!/srv/x**",
            "!/srv/x{a}",
            "!/srv/x{1",
            "!/srv/x\\",
        ],
        "unset",
    );
    for rule in ["!/usr/sbin", "@@if defined X\n-/usr/sbin\n@@endif"] {
        for main in [
            "@@include /one\n/usr/sbin/auditctl p+i",
            "/usr/sbin/auditctl p+i\n@@x_include /one",
        ] {
            let files = Files::from([("/one", vec![rule.to_string()])]);
            let got = read_with(
                "aide",
                "/usr/sbin/auditctl",
                &with_drop_ins(main, &[]),
                &files,
            );
            assert_eq!(got.as_deref(), Ok("unset"), "{main:?}: {rule:?}");
        }
    }
}

#[test]
fn an_aide_exclusion_of_another_path() {
    check_exclusions(
        &[
            "!/srv",
            "!/usr/sbin/auditd",
            "!/usr/sbin/auditctl2",
            // No release drops the files below the root folder for this line.
            "!/$",
            // A `$` that ends in front of the rest of the path.
            "!/usr/sbin/audit$",
            "!/us$",
            "!/usr/sbin/audit[a-d]$",
            "!/usr/sbin/audit[^c]tl$",
            "!/usr/sbin/audit\\.tl$",
            "#!/usr/sbin",
            // Lines of the packaged files.
            "@@if not defined RUN\n@@define RUN run\n@@endif\n!/@@{RUN}/udev$ d",
            "!/(var/)?tmp/systemd-private-[[:xdigit:]]{32}-[-[:alnum:]]+\\.service-[[:alnum:]]{6}$ d",
            "!/var/log/aide/aide\\.log(\\.[0-6](\\.gz)?)$f",
            "!/srv/certs/@@{DOMAINS}/(cert|chain)-(143\\\\d{7}|1[5-9]\\\\d{8})\\\\.pem$ f",
        ],
        "present",
    );
}

/// From 0.19.1 on, aide reads the files in a folder that only a `!/` line matches. An older release
/// leaves them out, and so does every release for a `-/` line.
#[test]
fn the_version_of_aide_decides_about_the_folders_above() {
    let read = |version: Option<&str>, rule: &str| {
        let texts = Texts {
            main: Some(format!("{SELECTION}\n{rule}")),
            aide_version: version.map(str::to_string),
            ..Texts::default()
        };
        read_with("aide", "/usr/sbin/auditctl", &texts, &Files::new()).unwrap()
    };
    let old = [
        None,
        Some("0.17.4-1ubuntu0.2"),
        Some("0.18.3-1+deb12u5"),
        Some("0.18.6-2ubuntu0.1"),
        // An epoch does not make a release newer.
        Some("1:0.18.6-2"),
        Some("0.19.1~rc1-1"),
        // No version.
        Some("not-installed"),
        Some(""),
    ];
    let new = [
        Some("0.19.1-2+deb13u6"),
        Some("0.19.1"),
        Some("0.19.5-4"),
        Some("0.20-1"),
        Some("1:0.19.5-4"),
    ];
    for (versions, folder_rule) in [(&old[..], "unset"), (&new[..], "present")] {
        for version in versions {
            for (rule, want) in [
                ("!/usr$", folder_rule),
                ("!/usr/sbin$", folder_rule),
                ("!/usr/[^/]*$", folder_rule),
                ("@@define D usr/sbin\n!/@@{D}$", folder_rule),
                // The path itself, also with no end.
                ("!/usr/sbin/auditctl$", "unset"),
                ("!/usr/sbin", "unset"),
                ("!/", "unset"),
                ("!/srv|/usr$", "unset"),
                ("-/usr/sbin$", "unset"),
                ("-/usr$", "unset"),
                ("-/$", "unset"),
                ("!/$", "present"),
                ("-/srv$", "present"),
            ] {
                assert_eq!(read(*version, rule), want, "{version:?}: {rule:?}");
            }
        }
    }
}

/// An exclusion with a variable, for the value that the variable has at the line.
#[test]
fn the_variables_of_an_aide_exclusion() {
    let rule = "!/@@{D}/sbin/auditctl$";
    let cases = |lines: &[&str]| -> Vec<String> {
        let with_rule = |line: &&str| format!("{line}\n{rule}");
        lines.iter().map(with_rule).collect()
    };
    let check_lines = |lines: &[&str], want: &str| {
        let texts = cases(lines);
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        check_exclusions(&texts, want);
    };
    check_lines(
        &[
            "@@define D usr",
            "@@define D  usr # note",
            "@@define D (usr|srv)",
            "@@define D srv\n@@define D usr",
            // One with no known value can be any text.
            "",
            "@@define D srv\n@@undef D",
            "@@define D srv\n@@undef D # note",
            "@@define D @@{E}",
            "@@ifdef X\n@@define D srv\n@@endif",
            "@@define D srv\n@@ifdef X\n@@define D usr\n@@endif",
            "@@define D srv\n@@ifdef X\n@@undef D\n@@endif",
            "@@ifdef X\n@@define D srv\n@@else\n@@define D usr\n@@endif",
            // The default of a variable that has no value.
            "@@ifndef D\n@@define D usr\n@@endif",
            "@@if not defined D\n@@define D usr\n@@endif",
            "@@ifndef D\n@@define D srv\n@@else\n@@define D usr\n@@endif",
            "@@define D usr\n@@ifndef D\n@@define D srv\n@@endif",
            "@@ifdef X\n@@define D usr\n@@endif\n@@ifndef D\n@@define D srv\n@@endif",
            "@@ifndef E\n@@define D srv\n@@endif",
            // The value of a variable in a value is the one at the `@@define`.
            "@@define E usr\n@@define D @@{E}\n@@define E srv",
        ],
        "unset",
    );
    check_lines(
        &[
            "@@define D srv",
            "@@define D srv # usr",
            "@@define D \"usr\"",
            "@@define D usr#note",
            "@@define D",
            "@@define D usr\n@@define D srv",
            "@@define D srv\n@@ifdef X\n@@define D srv\n@@endif",
            "@@ifdef X\n@@define D srv\n@@else\n@@define D srv\n@@endif",
            "@@ifndef D\n@@define D srv\n@@endif",
            "@@if not defined D\n@@define D srv\n@@endif",
            "@@define D srv\n@@ifndef D\n@@define D usr\n@@endif",
            "@@define E srv\n@@define D @@{E}\n@@define E usr",
        ],
        "present",
    );
    check_exclusions(
        &["@@define D\n!/usr@@{D}/sbin/auditctl$", "!/usr/@@{X"],
        "unset",
    );
    check_exclusions(&["!/srv/@@{X}/a$", "!/@@{X}/bin$"], "present");
    // An escaped blank is a part of the value.
    let read_blank = |main: &str| read("aide", "/usr/sbin/auditctl", main);
    let blank = format!("{SELECTION}\n@@define D usr\\ x\n!/@@{{D}}");
    assert_eq!(read_blank(&blank).as_deref(), Ok("present"));
    // The definitions of an included file hold after it.
    let files = Files::from([("/one", vec!["@@define D usr".to_string()])]);
    let main = with_drop_ins(
        &format!("{SELECTION}\n@@define D srv\n@@include /one\n{rule}"),
        &[],
    );
    let got = read_with("aide", "/usr/sbin/auditctl", &main, &files);
    assert_eq!(got.as_deref(), Ok("unset"));
}

/// The parser does not read these files as aide does, so an exclusion in them is not known.
#[test]
fn an_aide_include_that_can_hold_an_exclusion() {
    check_exclusions(
        &[
            "@@ifdef X\n@@include /none\n@@endif",
            "@@ifdef X\n@@else\n@@x_include /none .*\n@@endif",
            "@@include /none .* /usr",
        ],
        "unset",
    );
    check_exclusions(&["@@include /none", "@@x_include /none .*"], "present");
}

/// Values that double and conditions in conditions end at a limit.
#[test]
fn the_limits_of_aide_variables() {
    let mut double = "@@define D0 srv/\n".to_string();
    for n in 1..64 {
        double += &format!("@@define D{n} @@{{D{0}}}@@{{D{0}}}\n", n - 1);
    }
    check_exclusions(&[&format!("{double}!/@@{{D3}}$")], "present");
    check_exclusions(&[&format!("{double}!/@@{{D63}}$")], "unset");
    let long = |length: usize| format!("!/{}", "x".repeat(length - 1));
    check_exclusions(&[&long(16 * 1024)], "present");
    check_exclusions(&[&long(16 * 1024 + 1)], "unset");
    // All values and expressions together.
    let many = |count: usize| format!("{}\n", long(16 * 1024)).repeat(count);
    check_exclusions(&[&many(64)], "present");
    check_exclusions(&[&many(65)], "unset");
    let nested = |depth: usize| {
        let open = "@@ifdef X\n".repeat(depth);
        read(
            "aide",
            "/usr/sbin/auditctl",
            &format!("{SELECTION}\n{open}{}", "@@endif\n".repeat(depth)),
        )
    };
    assert_eq!(nested(64).as_deref(), Ok("present"));
    assert!(nested(65).is_err());
}

#[test]
fn expressions_of_aide_includes() {
    for (expression, name, want) in [
        ("^[a-zA-Z0-9_-]+$", "31_aide_apt", Some(true)),
        ("^[a-zA-Z0-9_-]+$", "x.conf", Some(false)),
        ("^[a-zA-Z0-9_-]+$", "", Some(false)),
        ("\\.conf$", "x.conf", Some(true)),
        ("\\.conf$", "xconf", Some(false)),
        ("\\.conf$", "x.conf.old", Some(false)),
        ("conf", "x.conf.old", Some(true)),
        ("^x.?y*z$", "xz", Some(true)),
        ("^x.?y*z$", "xayyz", Some(true)),
        ("^x.?y*z$", "xabz", Some(false)),
        ("^[^.]*$", "a-b", Some(true)),
        ("^[^.]*$", "a.b", Some(false)),
        ("^[]a]+$", "a]", Some(true)),
        ("", "anything", Some(true)),
        ("a|b", "a", None),
        ("(a)", "a", None),
        ("a{2}", "aa", None),
        ("[[:alpha:]]", "a", None),
        ("\\d", "1", None),
        ("[a", "a", None),
        ("*a", "a", None),
    ] {
        assert_eq!(name_matches(expression, name), want, "{expression} {name}");
    }
}

// --- rsyslog ----------------------------------------------------------------------------------

const IMTCP: &str = "input(type=\"imtcp\" port=\"514\")";

/// Checks the value of a key for each text, once as the main file and once as an included file.
fn check_rsyslog(key: &str, cases: &[(&str, &str)]) {
    for (text, want) in cases {
        let got = read("rsyslog", key, text);
        assert_eq!(got.as_deref(), Ok(*want), "{key}: {text:?}");
        let files = Files::from([("/etc/rsyslog.d/*.conf", vec![text.to_string()])]);
        for include in [
            "$IncludeConfig /etc/rsyslog.d/*.conf",
            "include(file=\"/etc/rsyslog.d/*.conf\")",
            "INCLUDE( mode=\"optional\" file=\"/etc/rsyslog.d/*.conf\" )",
        ] {
            let got = read_with("rsyslog", key, &with_drop_ins(include, &[]), &files);
            assert_eq!(got.as_deref(), Ok(*want), "{key}, included: {text:?}");
        }
    }
}

#[test]
fn rsyslog_inputs() {
    check_rsyslog(
        "input_imtcp",
        &[
            (IMTCP, "present"),
            ("INPUT(TYPE=\"IMTCP\" PORT=\"514\")", "present"),
            ("input( port = \"514\"\n  type = \"imtcp\"\n)", "present"),
            ("input\n(type=\"imtcp\")", "present"),
            ("input(type=\"imtcp\" port=\"0\")", "present"),
            ("input(type=\"imtcp\" config.enabled=\"off\")", "present"),
            ("input(type=\"im\\164cp\")", "present"),
            ("input(address=[\"a\", \"b\"] type=\"imtcp\")", "present"),
            ("$InputTCPServerRun 514", "present"),
            ("$inputtcpserverrun 514", "present"),
            ("module(load=\"imtcp\")", "unset"),
            ("$ModLoad imtcp", "unset"),
            ("input(type=\"imudp\" port=\"514\")", "unset"),
            ("# input(type=\"imtcp\")", "unset"),
            ("/* input(type=\"imtcp\") */", "unset"),
            ("/* a\ninput(type=\"imtcp\")\n*/", "unset"),
            ("# note \\\ninput(type=\"imtcp\")", "unset"),
            ("#$InputTCPServerRun 514", "unset"),
            ("module(load=\"x\" note=\"input(type='imtcp')\")", "unset"),
        ],
    );
    check_rsyslog(
        "input_imudp",
        &[
            ("input(type=\"imudp\" port=\"514\")", "present"),
            ("$UDPServerRun 514", "present"),
            ("$udpserverrun 514", "present"),
            (IMTCP, "unset"),
            ("$ModLoad imudp", "unset"),
            ("module(load=\"imudp\")", "unset"),
        ],
    );
    let listeners = [
        ("input_imptcp", "imptcp", Some("$InputPTCPServerRun")),
        ("input_imrelp", "imrelp", Some("$InputRELPServerRun")),
        ("input_imgssapi", "imgssapi", Some("$InputGSSServerRun")),
        ("input_imdtls", "imdtls", None),
        ("input_imczmq", "imczmq", None),
    ];
    for (key, module, directive) in listeners {
        let input = format!("input(type=\"{module}\" port=\"1\")");
        check_rsyslog(
            key,
            &[
                (&input, "present"),
                (&input.to_ascii_uppercase(), "present"),
                (
                    &format!("input(type=\"{module}\" config.enabled=\"off\")"),
                    "present",
                ),
                (&format!("module(load=\"{module}\")"), "unset"),
                (&format!("$ModLoad {module}"), "unset"),
                (&format!("action(type=\"{module}\")"), "unset"),
                (IMTCP, "unset"),
            ],
        );
        check_rsyslog("input_imtcp", &[(&input, "unset")]);
        if let Some(directive) = directive {
            let line = format!("{directive} 1");
            check_rsyslog(
                key,
                &[(&line, "present"), (&line.to_ascii_lowercase(), "present")],
            );
            check_rsyslog("input_imtcp", &[(&line, "unset")]);
        }
    }
}

/// An imptcp input with a path listens on a Unix socket and not on the network.
#[test]
fn an_imptcp_input_on_a_unix_socket() {
    check_rsyslog(
        "input_imptcp",
        &[
            ("input(type=\"imptcp\" path=\"/w/s\")", "unset"),
            ("input(type=\"imptcp\" port=\"1\" path=\"/w/s\")", "unset"),
            ("input(type=\"imptcp\" path=`echo $X`)", "unset"),
            (
                "input(type=\"imptcp\" path=\"/w/s\")\ninput(type=\"imptcp\" port=\"1\")",
                "present",
            ),
        ],
    );
    check_rsyslog(
        "input_imtcp",
        &[("input(type=\"imtcp\" path=\"/w/s\")", "present")],
    );
}

/// An input still counts after each line that holds the characters of a comment as plain text.
#[test]
fn an_rsyslog_input_after_text_that_looks_like_a_comment() {
    for line in [
        "$IncludeConfig /etc/rsyslog.d/*.list",
        "$IncludeConfig /etc/none/*.conf # note",
        "*.* /w/*x.out",
        "*.* /w/a.out # b /* c",
        "*.* -/w/*x.out",
        "*.* |/w/*x.pipe",
        "*.* :omusrmsg:/*",
        "*.* ?Dyn/*",
        "*.* @host /*",
        "# note /var/log/*.log",
        "if $msg contains 'zz' then /w/*b.out",
        "if $msg contains '/*' then stop",
        "if ($msg contains \"a \\\" /*\") then { stop }",
        "if $!then == 1 then /w/*b.out",
        "if $msg contains 'a' /* then */ then /w/*b.out",
        ":msg, contains, \"/*\" /w/c.out",
        "  :msg, !contains, \"a \\\" /*\" stop",
        "*.* /* x */ /w/d.out",
        "auth,authpriv.*;mail.none /w/*",
        "template(name=\"a\" type=\"string\" string=\"/w/*q\")",
        "template(name=\"a\" type=\"list\") { constant(value=\"/*\") property(name=\"msg\") }",
        "module(load=\"a\" /* ) */ b=\"c\" # ) /*\n)",
        "set $.x = \"/*\";",
        "foreach ($.x in $!y) do { /w/*b.out\n}",
        "call other /* a */",
        "!prog\n*.* /w/*x.out",
        "/* */",
    ] {
        check_rsyslog(
            "input_imtcp",
            &[
                (&format!("{line}\n{IMTCP}"), "present"),
                (&format!("{IMTCP}\n{line}"), "present"),
            ],
        );
        check_rsyslog("input_imtcp", &[(line, "unset")]);
    }
    let inside = "input(type=\"imtcp\" /* ) */ port=\"514\")";
    check_rsyslog("input_imtcp", &[(inside, "present")]);
}

/// An empty or blank line ends a line that goes on, so what follows it counts.
#[test]
fn an_empty_line_ends_a_continued_rsyslog_line() {
    for first in ["# note \\", "*.* /w/x.out \\", "# note \\\n \\"] {
        for middle in ["", "  \t", "\r"] {
            check_rsyslog(
                "input_imtcp",
                &[(&format!("{first}\n{middle}\n{IMTCP}"), "present")],
            );
            check_rsyslog(
                "$FileCreateMode",
                &[(
                    &format!(
                        "$FileCreateMode 0600\n{first}\n{middle}\n$FileCreateMode 0644\n*.* /w/a"
                    ),
                    "0644",
                )],
            );
        }
        check_rsyslog("input_imtcp", &[(&format!("{first}\n{IMTCP}"), "unset")]);
    }
    let files = Files::from([("/a", vec![IMTCP.to_string()])]);
    let main = with_drop_ins("# note \\\n\n$IncludeConfig /a", &[]);
    let got = read_with("rsyslog", "input_imtcp", &main, &files);
    assert_eq!(got.as_deref(), Ok("present"));
}

/// rsyslog splits a line that is longer than its buffer.
#[test]
fn a_long_rsyslog_line_is_refused() {
    let comment = |length: usize| format!("#{}\n{IMTCP}", "x".repeat(length - 1));
    let got = read("rsyslog", "input_imtcp", &comment(10_238));
    assert_eq!(got.as_deref(), Ok("present"));
    assert!(read("rsyslog", "input_imtcp", &comment(10_239)).is_err());
}

#[test]
fn rsyslog_forwarding() {
    check_rsyslog(
        "action_forward",
        &[
            ("action(type=\"omfwd\" target=\"a\")", "present"),
            ("*.* action(TYPE=\"OMFWD\" target=\"a\")", "present"),
            ("action(type=\"omfwd\" config.enabled=\"on\")", "present"),
            ("*.* @host", "present"),
            ("*.* @@host", "present"),
            ("*.* /w/a\n& @@host", "present"),
            ("*.* @@(o)host:514", "present"),
            ("*.* @[::1]", "present"),
            ("*.* @@192.0.2.1:514;Format", "present"),
            ("if $msg contains 'a' then @@host", "present"),
            ("if $msg contains '@' then {\n  @@host\n}", "present"),
            ("*.* \\\n    @@host", "present"),
            ("action(type=\"omfwd\" config.enabled=\"off\")", "unset"),
            (
                "action(type=\"omfwd\" config.enabled=`echo on`)\n*.* @@host",
                "present",
            ),
            ("action(type=\"omfile\" file=\"/w/a\")", "unset"),
            ("# *.* @@host", "unset"),
            ("/* *.* @@host */", "unset"),
            ("#a \\\n*.* @@host", "unset"),
            ("*.* /w/a @host", "unset"),
            ("*.* /w/@host", "unset"),
            ("*.* @", "unset"),
            ("*.* @@(o", "unset"),
            ("*.* @/host", "unset"),
            (
                "template(name=\"a\" type=\"string\" string=\"\n@host\")",
                "unset",
            ),
            ("if $msg contains '@@host' then stop", "unset"),
            (":msg, contains, \"@@host\" stop", "unset"),
            ("$ActionName @@host", "unset"),
        ],
    );
    // Whether this action forwards is not in the files. The other keys do not depend on it.
    let unknown = "action(type=\"omfwd\" config.enabled=`echo on`)";
    assert!(read("rsyslog", "action_forward", unknown).is_err());
    let got = read("rsyslog", "input_imtcp", unknown);
    assert_eq!(got.as_deref(), Ok("unset"));
}

#[test]
fn rsyslog_forwarding_over_relp() {
    check_rsyslog(
        "action_forward",
        &[
            ("action(type=\"omrelp\" target=\"a\")", "present"),
            ("*.* action(TYPE=\"OMRELP\" target=\"a\")", "present"),
            ("action(type=\"omrelp\" config.enabled=\"on\")", "present"),
            ("action(type=\"omrelp\" config.enabled=\"off\")", "unset"),
            ("*.* :omrelp:host:2514", "present"),
            ("*.* :omrelp:[::1]:2514", "present"),
            (
                "action(type=\"omrelp\" config.enabled=`echo on`)\n*.* :omrelp:host:2514",
                "present",
            ),
            ("*.* :omrelp:", "unset"),
            // Options in brackets belong to `@` only. Here they are part of the host name.
            ("*.* :omrelp:(o)host:2514", "unset"),
            ("*.* :OMRELP:host", "unset"),
            ("module(load=\"omrelp\")", "unset"),
            // One module that forwards is enough, whatever the other one does.
            (
                "*.* @@host\naction(type=\"omrelp\" target=\"b\" config.enabled=`echo on`)",
                "present",
            ),
            (
                "action(type=\"omfwd\" config.enabled=`echo on`)\n*.* :omrelp:host:2514",
                "present",
            ),
        ],
    );
    let unknown = "action(type=\"omrelp\" config.enabled=`echo on`)";
    assert!(read("rsyslog", "action_forward", unknown).is_err());
    let off = format!("action(type=\"omfwd\" config.enabled=\"off\")\n{unknown}");
    assert!(read("rsyslog", "action_forward", &off).is_err());
    check_rsyslog("input_imtcp", &[(unknown, "unset")]);
}

#[test]
fn rsyslog_file_mode() {
    check_rsyslog(
        "$FileCreateMode",
        &[
            ("", "unset"),
            // rsyslog creates these files with the default mode, 0644.
            ("*.* /w/a", "0644"),
            ("*.* -/w/a", "0644"),
            ("*.* ?Dyn", "0644"),
            ("*.* :omfile:/w/a", "0644"),
            // These create no file.
            ("*.* @host", "unset"),
            ("*.* |/w/a", "unset"),
            ("*.* :omusrmsg:*", "unset"),
            // No action uses these modes.
            ("$FileCreateMode 0640", "unset"),
            ("$FileCreateMode 0600\n$FileCreateMode 0040", "unset"),
            ("$FileCreateMode 0640\n*.* /w/a", "0640"),
            ("$filecreatemode   0640   # closed\n*.* /w/a", "0640"),
            // These actions create their files with the default mode, 0644.
            ("*.* /w/a\n$FileCreateMode 0600", "0644"),
            ("*.* -/w/a\n$FileCreateMode 0600", "0644"),
            ("*.* ?Dyn\n$FileCreateMode 0600", "0644"),
            ("*.* -?Dyn\n$FileCreateMode 0600", "0644"),
            ("*.* :omfile:-/w/a\n$FileCreateMode 0600", "0644"),
            (
                "$FileCreateMode 0600\n$ResetConfigVariables\n*.* /w/a",
                "0644",
            ),
            ("$FileCreateMode 0600\n$ResetConfigVariables", "unset"),
            // These do not take their mode from the directive.
            (
                "action(type=\"omfile\" file=\"/w/a\")\n$FileCreateMode 0600",
                "0644",
            ),
            (
                "*.* @host\n*.* :omusrmsg:*\n*.* |/w/a\n$FileCreateMode 0600",
                "unset",
            ),
            ("# *.* /w/a\n$FileCreateMode 0600", "unset"),
        ],
    );
    for refused in [
        "$FileCreateMode",
        "$FileCreateMode ",
        "$FileCreateMode 640",
        "$FileCreateMode 1640",
        "$FileCreateMode 0648",
        "$FileCreateMode 00640",
        "$FileCreateMode \"0640\"",
        "$FileCreateMode 0640 x",
        "$FileCreateMode 0640\n$FileCreateMode",
    ] {
        assert!(
            read("rsyslog", "$FileCreateMode", refused).is_err(),
            "{refused:?}"
        );
    }
}

#[test]
fn the_mode_of_an_rsyslog_omfile_action() {
    const PLAIN: &str = "action(type=\"omfile\" file=\"/w/a\")";
    const MODULE: &str = "module(load=\"builtin:omfile\" fileCreateMode=\"0640\")";
    let own = |mode: &str| format!("action(type=\"omfile\" fileCreateMode=\"{mode}\")");
    check_rsyslog(
        "$FileCreateMode",
        &[
            (PLAIN, "0644"),
            ("*.* action(TYPE=\"OMFILE\" file=\"/w/a\")", "0644"),
            (&own("0640"), "0640"),
            (&own("00640"), "0640"),
            (&own("01640"), "1640"),
            (&format!("$FileCreateMode 0640\n{}", own("0600")), "0600"),
            (&format!("$FileCreateMode 0600\n{PLAIN}"), "0644"),
            (
                "action(type=\"omfile\" fileCreateMode=\"0600\" fileCreateMode=\"0040\")",
                "0640",
            ),
            (
                "action(type=\"omfile\" config.enabled=\"off\" fileCreateMode=\"0644\")",
                "unset",
            ),
            (
                "action(type=\"omfile\" config.enabled=`echo on` fileCreateMode=\"0600\")",
                "0600",
            ),
            // The first line for the module that is on counts, for the actions after it.
            (MODULE, "unset"),
            (&format!("{MODULE}\n{PLAIN}"), "0640"),
            (&format!("{PLAIN}\n{MODULE}"), "0644"),
            (
                &format!(
                    "{MODULE}\nmodule(load=\"builtin:omfile\" fileCreateMode=\"0644\")\n{PLAIN}"
                ),
                "0640",
            ),
            (
                &format!("module(load=\"builtin:omfile\")\n{MODULE}\n{PLAIN}"),
                "0644",
            ),
            (
                &format!("module(load=\"builtin:OMFILE\" fileCreateMode=\"0640\")\n{PLAIN}"),
                "0644",
            ),
            (
                &format!(
                    "module(load=\"builtin:omfile\" config.enabled=\"off\" fileCreateMode=\"0640\")\n{PLAIN}"
                ),
                "0644",
            ),
            (
                &format!(
                    "module(load=\"builtin:omfile\" config.enabled=\"off\" fileCreateMode=\"0600\")\n{MODULE}\n{PLAIN}"
                ),
                "0640",
            ),
            (&format!("{MODULE}\n{}", own("0600")), "0600"),
            // The module does not change an action of the old syntax.
            (&format!("{MODULE}\n*.* /w/a"), "0644"),
        ],
    );
    let files = Files::from([
        ("/a", vec![MODULE.to_string()]),
        ("/b", vec![PLAIN.to_string()]),
    ]);
    let main = with_drop_ins("$IncludeConfig /a\n$IncludeConfig /b", &[]);
    let got = read_with("rsyslog", "$FileCreateMode", &main, &files);
    assert_eq!(got.as_deref(), Ok("0640"));
}

/// A mode that the files do not tell is an error of the mode only.
#[test]
fn an_rsyslog_omfile_mode_that_is_not_known() {
    let refused = |text: &str| {
        let got = read("rsyslog", "$FileCreateMode", text);
        assert!(got.is_err(), "{text:?}: {got:?}");
        check_rsyslog("input_imtcp", &[(&format!("{text}\n{IMTCP}"), "present")]);
    };
    for mode in [
        "\"640\"",
        "\"0648\"",
        "\"\"",
        "\"0640 x\"",
        "\"000640\"",
        "`echo 0640`",
    ] {
        let action = format!("action(type=\"omfile\" fileCreateMode={mode})");
        refused(&action);
        refused(&format!("$FileCreateMode 0644\n{action}"));
        refused(&format!("{action}\naction(type=\"omfile\")"));
    }
    for module in [
        "module(load=\"builtin:omfile\" config.enabled=`echo on` fileCreateMode=\"0640\")",
        "module(load=`echo $X` fileCreateMode=\"0640\")",
        "module(load=\"builtin:omfile\" fileCreateMode=\"640\")",
        "module(load=\"builtin:omfile\" fileCreateMode=`echo 0640`)",
    ] {
        refused(&format!("{module}\naction(type=\"omfile\")"));
        // Nothing uses the mode of the module.
        let own = format!("{module}\naction(type=\"omfile\" fileCreateMode=\"0640\")");
        check_rsyslog("$FileCreateMode", &[(module, "unset"), (&own, "0640")]);
    }
    // A line that can be the first one for omfile gives no mode, so its files have the default.
    const FIRST: &str = "module(load=`echo $X`)";
    const PLAIN: &str = "action(type=\"omfile\")";
    let second = |mode: &str| format!("module(load=\"builtin:omfile\" fileCreateMode=\"{mode}\")");
    let closed = second("0600");
    refused(&format!("{FIRST}\n{closed}\n{PLAIN}"));
    refused(&format!(
        "module(load=`echo $X` config.enabled=`echo on`)\n{closed}\n{PLAIN}"
    ));
    check_rsyslog(
        "$FileCreateMode",
        &[
            (
                &format!("{FIRST}\naction(type=\"omfile\" fileCreateMode=\"0640\")"),
                "0640",
            ),
            (&format!("{FIRST}\n{closed}"), "unset"),
            // Both lines give the same mode.
            (&format!("{FIRST}\n{PLAIN}"), "0644"),
            (&format!("{FIRST}\n{}\n{PLAIN}", second("0644")), "0644"),
            // This line is not the first one for omfile.
            (&format!("{closed}\n{FIRST}\n{PLAIN}"), "0600"),
            (
                &format!("module(load=`echo $X` config.enabled=\"off\")\n{closed}\n{PLAIN}"),
                "0600",
            ),
        ],
    );
}

/// A `$FileCreateMode` counts only when a file gets its mode. Each value is the one that the packaged
/// rsyslog of Debian 13, Debian 12, Ubuntu 24.04 and Ubuntu 22.04 gave its files. The rows with
/// `ROTATED` leave out Ubuntu 22.04, whose rsyslog does not know `rotation.sizeLimit`.
#[test]
fn an_rsyslog_mode_counts_only_when_a_file_gets_it() {
    const CLOSED: &str = "$FileCreateMode 0640";
    const WIDE: &str = "$FileCreateMode 0644";
    const OWNER: &str = "$FileCreateMode 0600";
    const FILE: &str = "*.* /w/a";
    const REMOTE: &str = "*.* @192.0.2.10";
    const OWN: &str = "action(type=\"omfile\" file=\"/w/a\" fileCreateMode=\"0600\")";
    const ROTATED: &str = "action(type=\"omfile\" file=\"/w/a\" fileCreateMode=\"0600\" \
                           rotation.sizeLimit=\"500\" rotation.sizeLimitCommand=\"/w/c\")";
    const CHANNEL: &str = "$outchannel ch,/w/a,500,/w/c\n*.* :omfile:$ch";
    let cases: [(&[&str], &str); 16] = [
        // A mode that another line replaces before an action.
        (&[WIDE, CLOSED, FILE], "0640"),
        (&[CLOSED, WIDE, FILE], "0644"),
        // A mode that an action uses.
        (&[WIDE, FILE], "0644"),
        (&[WIDE, FILE, CLOSED, "*.* /w/b"], "0644"),
        // A wide mode after the last file action.
        (&[CLOSED, FILE, WIDE], "0640"),
        (&[CLOSED, "*.* ?Dyn", WIDE], "0640"),
        (&[CLOSED, FILE, "& /w/b", WIDE], "0640"),
        (&[CLOSED, "if $msg contains 'a' then /w/a", WIDE], "0640"),
        // Actions that create no file.
        (&[WIDE, REMOTE], "unset"),
        (&[CLOSED, FILE, WIDE, REMOTE], "0640"),
        (&[WIDE, "*.* :omusrmsg:*", "*.* |/w/p"], "unset"),
        // An `omfile` action has its own mode, until a rotation by size.
        (&[WIDE, OWN], "0600"),
        (&[ROTATED, WIDE], "0644"),
        (&[WIDE, ROTATED, CLOSED], "0640"),
        // An output channel takes the mode at the action, then the mode at the end.
        (&[OWNER, CHANNEL, CLOSED], "0640"),
        (&[OWNER, CHANNEL, WIDE], "0644"),
    ];
    for (lines, want) in cases {
        check_rsyslog("$FileCreateMode", &[(&lines.join("\n"), want)]);
    }
}

/// The file after a rotation by size has the mode that the old syntax has at the end.
#[test]
fn the_mode_after_an_rsyslog_rotation_by_size() {
    const ROTATED: &str = "action(type=\"omfile\" fileCreateMode=\"0600\" \
                           rotation.sizeLimit=\"500\" rotation.sizeLimitCommand=\"/w/c\")";
    const CLOSED: &str = "$FileCreateMode 0640";
    const RESET: &str = "$ResetConfigVariables";
    check_rsyslog(
        "$FileCreateMode",
        &[
            (ROTATED, "0644"),
            (&format!("{CLOSED}\n{ROTATED}"), "0640"),
            (&format!("{ROTATED}\n{CLOSED}"), "0640"),
            (&format!("{CLOSED}\n{ROTATED}\n{RESET}"), "0644"),
            (&format!("{ROTATED}\n{CLOSED}\n{RESET}"), "0644"),
            (
                "action(type=\"omfile\" fileCreateMode=\"0600\" rotation.sizeLimit=`echo 1`)",
                "0644",
            ),
            (
                "action(type=\"omfile\" config.enabled=\"off\" rotation.sizeLimit=\"500\")",
                "unset",
            ),
            // An output channel has a size limit too.
            (&format!("{CLOSED}\n*.* :omfile:$ch"), "0640"),
            (&format!("{CLOSED}\n*.* :omfile:$ch\n{RESET}"), "0644"),
            (&format!("{CLOSED}\n*.* /w/a\n{RESET}"), "0640"),
        ],
    );
    let files = Files::from([("/a", vec![RESET.to_string()])]);
    let main = format!("{CLOSED}\n{ROTATED}\n$IncludeConfig /a");
    let got = read_with(
        "rsyslog",
        "$FileCreateMode",
        &with_drop_ins(&main, &[]),
        &files,
    );
    assert_eq!(got.as_deref(), Ok("0644"));
}

/// The files share one state, in reading order.
#[test]
fn the_rsyslog_mode_holds_after_an_included_file() {
    let files = Files::from([
        ("/a", vec!["*.* /w/a\n$FileCreateMode 0600".to_string()]),
        ("/b", vec!["*.* /w/b".to_string()]),
    ]);
    for (main, want) in [
        ("$IncludeConfig /a\n$IncludeConfig /b\n*.* /w/c", "0644"),
        (
            "$FileCreateMode 0640\n$IncludeConfig /a\n$IncludeConfig /b",
            "0640",
        ),
        ("$FileCreateMode 0600\n$IncludeConfig /a\n*.* /w/c", "0600"),
    ] {
        let got = read_with(
            "rsyslog",
            "$FileCreateMode",
            &with_drop_ins(main, &[]),
            &files,
        );
        assert_eq!(got.as_deref(), Ok(want), "{main:?}");
    }
}

#[test]
fn rsyslog_refuses_what_it_cannot_know() {
    for text in [
        "include(text=\"input(type='imtcp')\")",
        "include(text=`echo $X`)",
        "include(file=`echo $X`)",
        "include(file=\"/a\" config.enabled=`echo $X`)",
        "input(type=`echo $X`)",
        // A comment, a text or a bracket with no end hides the rest.
        "/* a",
        "input(type=\"imtcp",
        "input(type=\"imtcp\"",
        "if $msg contains 'a",
        "input(type='imtcp')",
        "input(type=imtcp)",
        "$IncludeConfig",
    ] {
        assert!(read("rsyslog", "input_imtcp", text).is_err(), "{text:?}");
    }
    let files = Files::from([("/a", vec![IMTCP.to_string()])]);
    let off = with_drop_ins("include(file=\"/a\" config.enabled=\"off\")", &[]);
    let got = read_with("rsyslog", "input_imtcp", &off, &files);
    assert_eq!(got.as_deref(), Ok("unset"));
}

// --- The limits -------------------------------------------------------------------------------

/// The value after a chain of included files, the last one at this depth.
fn chain(id: &str, key: &str, line: &str, end: &str, depth: usize) -> Result<String, ParseError> {
    let mut read_files = 0;
    let texts = with_drop_ins(if depth == 0 { end } else { line }, &[]);
    value(config_file(id).unwrap(), key, &texts, &mut |_: &Include| {
        read_files += 1;
        Ok(vec![
            if read_files == depth { end } else { line }.to_string(),
        ])
    })
}

#[test]
fn include_depth() {
    for (id, key, line, end, want) in [
        (
            "rsyslog",
            "input_imtcp",
            "$IncludeConfig /a",
            IMTCP,
            "present",
        ),
        ("ssh_client", "Ciphers", "Include /a", "Ciphers a", "a"),
        ("chrony", "user", "include /a", "user root", "root"),
        (
            "aide",
            "/usr/sbin/auditctl",
            "@@include /a",
            "/usr/sbin/auditctl p",
            "present",
        ),
    ] {
        for depth in [0, 1, MAX_INCLUDE_DEPTH] {
            let got = chain(id, key, line, end, depth);
            assert_eq!(got.as_deref(), Ok(want), "{id} {depth}");
        }
        let too_deep = chain(id, key, line, end, MAX_INCLUDE_DEPTH + 1);
        assert_eq!(
            too_deep,
            Err(ParseError("the included files are nested too deeply")),
            "{id}"
        );
        // A file that includes itself twice does not read files without end.
        let texts = with_drop_ins(line, &[]);
        let twice = value(config_file(id).unwrap(), key, &texts, &mut |_: &Include| {
            Ok(vec![line.to_string(), line.to_string()])
        });
        assert!(twice.is_err(), "{id}");
        let wide = value(config_file(id).unwrap(), key, &texts, &mut |_: &Include| {
            Ok(vec![String::new(); 1025])
        });
        assert_eq!(
            wide,
            Err(ParseError("the file includes too many files")),
            "{id}"
        );
    }
}

/// An error of the expand function is the error of the value.
#[test]
fn an_include_that_cannot_be_read() {
    for (id, key, line) in [
        ("rsyslog", "input_imtcp", "include(file=\"/a\")"),
        ("ssh_client", "Ciphers", "Include /a"),
        ("chrony", "user", "sourcedir /a"),
        ("aide", "/usr/sbin/auditctl", "@@include /a"),
    ] {
        let got = value(
            config_file(id).unwrap(),
            key,
            &with_drop_ins(line, &[]),
            &mut |_: &Include| Err(ParseError("reason")),
        );
        assert_eq!(got, Err(ParseError("reason")), "{id}");
    }
}
