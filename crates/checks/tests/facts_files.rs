//! The checks of `files`, on values of their facts.

mod common;

use checks::{Fact, Library, NoPlan, PlanInputs, State, library};

use common::{
    RELEASES, built_in, evaluate, files::FILES_CHECKS, get, item, key, partial, state_of,
};

/// The owner that a check of `files` allows on a distribution.
fn files_owner(id: &str, distribution: &str) -> &'static str {
    match (id, distribution) {
        ("files-syslog", "ubuntu 24.04" | "ubuntu 22.04") => "syslog",
        _ => "root",
    }
}

/// The state and the item keys of a check of `files`, whose reads all use the one value.
fn files_state(
    library: &Library,
    id: &str,
    distribution: &str,
    value: &str,
) -> (State, Vec<String>) {
    let check = get(library, id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    let (state, reason, items) = state_of(&check, distribution, &[(reads[0].clone(), value)]);
    assert_eq!(reason, None, "{id} {value:?}");
    (state, items)
}

/// Each limit of each check of `files`: a value at the limits is clean, and one bit of the mode,
/// another owner or another group beyond them is a finding.
#[test]
fn the_files_checks_match_their_table() {
    let library = built_in();
    for (id, _, argument, path, kind, mode, owner_read, groups) in FILES_CHECKS {
        let (fact, item, start) = match path {
            None => (Fact::FileMeta, argument, String::new()),
            Some(path) => (Fact::GlobMeta, path, format!("{path} ")),
        };
        let check = get(&library, id);
        assert_eq!(check.needed_reads(), [key(fact, &[argument])], "{id}");
        assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
        assert_eq!(
            check.plan(&self::item(item, &[]), &PlanInputs::default()),
            Err(NoPlan::NotYetAvailable),
            "{id}"
        );
        for distribution in RELEASES {
            let owner = files_owner(id, distribution);
            let group = groups.first().copied().unwrap_or("daemon");
            let expect = |mode: u32, owner: &str, group: &str, finding: bool| {
                let value = format!("{start}{kind} {mode:04o} {owner} {group}");
                let expected = if finding {
                    (State::Finding, vec![item.to_string()])
                } else {
                    (State::Clean, vec![])
                };
                let state = files_state(&library, id, distribution, &value);
                assert_eq!(state, expected, "{id} {distribution} {value}");
            };
            expect(mode, owner, group, false);
            expect(0, owner, group, false);
            for bit in (0..12).map(|n| 1 << n).filter(|bit| mode & bit == 0) {
                expect(mode | bit, owner, group, true);
            }
            expect(mode, "daemon", group, owner_read);
            for group in groups {
                expect(mode, owner, group, false);
            }
            expect(mode, owner, "users", !groups.is_empty());
            // A line that is wrong in every field is one item.
            expect(0o7777, "daemon", "users", true);
            let state = files_state(&library, id, distribution, "absent");
            assert_eq!(state, (State::Clean, vec![]), "{id}");
        }
    }
    for distribution in RELEASES {
        let state = |value| files_state(&library, "files-hosts-equiv", distribution, value);
        assert_eq!(state("absent"), (State::Clean, vec![]));
        for value in ["file 0600 root root", "link 0777 root root"] {
            let finding = (State::Finding, vec!["hosts_equiv".to_string()]);
            assert_eq!(state(value), finding, "{value}");
        }
    }
}

/// A link always has the mode 0777. Only the paths that are links on each release are left
/// out, and only while they are links.
#[test]
fn links_in_the_files_checks() {
    let library = built_in();
    for (id, value, items) in [
        (
            "files-bin-dirs",
            "/bin link 0777 root root\n/sbin link 0777 root root",
            &[][..],
        ),
        (
            "files-bin-dirs",
            "/usr/local/bin link 0777 root root",
            &["/usr/local/bin"],
        ),
        (
            "files-bin-dirs",
            "/bin directory 0777 root root\n/sbin link 0777 root root",
            &["/bin"],
        ),
        ("files-bin-dirs", "/bin link 0777 daemon root", &["/bin"]),
        (
            "files-lib-dirs",
            "/lib link 0777 root root\n/lib64 link 0777 root root",
            &[],
        ),
        (
            "files-lib-dirs",
            "/usr/local/lib link 0777 root root",
            &["/usr/local/lib"],
        ),
        (
            "files-lib-dirs",
            "/lib directory 0777 root root\n/lib64 link 0777 root root",
            &["/lib"],
        ),
        ("files-passwd", "link 0777 root root", &["passwd"]),
        // A linked key is not read, and its owner is.
        (
            "files-tls-private-keys",
            "/etc/ssl/private/a.key link 0777 root root",
            &[],
        ),
        (
            "files-tls-private-keys",
            "/etc/ssl/private/a.key link 0777 daemon root",
            &["/etc/ssl/private/a.key"],
        ),
        (
            "files-tls-private-keys",
            "/etc/ssl/private directory 0710 root root",
            &[],
        ),
        (
            "files-tls-private-keys",
            "/etc/ssl/private directory 0711 root root",
            &["/etc/ssl/private"],
        ),
        // The folder behind a link is not read, so the folder as a link is a finding.
        (
            "files-tls-private-keys",
            "/etc/ssl/private link 0777 root root\n/etc/ssl/private/a.key file 0640 root ssl-cert",
            &["/etc/ssl/private"],
        ),
        // Two files that are wrong are two items.
        (
            "files-tls-private-keys",
            "/etc/ssl/private/a.key file 0644 root root\n/etc/ssl/private/b.key file 0600 root root\n/etc/ssl/private/c.key file 0600 daemon root",
            &["/etc/ssl/private/a.key", "/etc/ssl/private/c.key"],
        ),
    ] {
        let state = if items.is_empty() {
            State::Clean
        } else {
            State::Finding
        };
        for distribution in RELEASES {
            let mut found = files_state(&library, id, distribution, value);
            found.1.sort_unstable();
            assert_eq!(found.0, state, "{id} {value:?}");
            assert_eq!(found.1, items, "{id} {value:?}");
        }
    }
}

/// `/var/log/btmp` keeps failed logins, so its widest mode is narrower than that of the other login
/// records.
#[test]
fn the_failed_logins_have_a_mode_of_their_own() {
    let library = built_in();
    for distribution in RELEASES {
        for (path, mode, finding) in [
            ("/var/log/btmp", "0600", false),
            ("/var/log/btmp", "0660", false),
            ("/var/log/btmp", "0644", true),
            ("/var/log/btmp", "0664", true),
            ("/var/log/btmp", "0661", true),
            ("/var/log/btmp", "0666", true),
            ("/var/log/wtmp", "0664", false),
            ("/var/log/lastlog", "0664", false),
            ("/run/utmp", "0664", false),
            ("/run/utmp", "0666", true),
        ] {
            let value = format!("{path} file {mode} root utmp");
            let expected = if finding {
                (State::Finding, vec![path.to_string()])
            } else {
                (State::Clean, vec![])
            };
            let state = files_state(&library, "files-wtmp-btmp", distribution, &value);
            assert_eq!(state, expected, "{value}");
        }
    }
}

/// The service systemd-journal-remote owns `/var/log/journal/remote` and the files in it. Its user
/// and group are accepted there, and the modes still count.
#[test]
fn the_journals_of_other_servers_belong_to_their_service() {
    let library = built_in();
    let (dirs, files) = ("files-journal-dirs", "files-journal-files");
    let service = "systemd-journal-remote";
    for (id, path, meta, finding) in [
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0755 {service} {service}"),
            false,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 2755 {service} systemd-journal"),
            false,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            "directory 2755 root systemd-journal".into(),
            false,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0775 {service} {service}"),
            true,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0755 daemon {service}"),
            true,
        ),
        (
            dirs,
            "/var/log/journal/remote",
            format!("directory 0755 {service} users"),
            true,
        ),
        // Another folder of the journal does not belong to the service.
        (
            dirs,
            "/var/log/journal/a",
            format!("directory 0755 {service} systemd-journal"),
            true,
        ),
        (
            dirs,
            "/var/log/journal/a",
            format!("directory 0755 root {service}"),
            true,
        ),
        (
            dirs,
            "/run/log/journal/remote",
            format!("directory 0755 {service} {service}"),
            true,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 {service} {service}"),
            false,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 {service} systemd-journal"),
            false,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0644 {service} {service}"),
            true,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 daemon {service}"),
            true,
        ),
        (
            files,
            "/var/log/journal/remote/a.journal",
            format!("file 0640 {service} users"),
            true,
        ),
        // The group of the service counts only on a file that the service owns.
        (
            files,
            "/var/log/journal/a/system.journal",
            format!("file 0640 root {service}"),
            true,
        ),
    ] {
        let value = format!("{path} {meta}");
        let expected = if finding {
            (State::Finding, vec![path.to_string()])
        } else {
            (State::Clean, vec![])
        };
        for distribution in RELEASES {
            let state = files_state(&library, id, distribution, &value);
            assert_eq!(state, expected, "{value}");
        }
    }
}

/// The advice for a folder clears the setgid bit, which is a finding too. `chmod` with four digits
/// keeps that bit on a folder.
#[test]
fn the_advice_for_a_folder_clears_the_special_bits() {
    let library = built_in();
    for (id, commands) in [
        ("files-bin-dirs", &["chmod u-s,g-s,o-t,go-w "][..]),
        ("files-lib-dirs", &["chmod u-s,g-s,o-t,go-w "]),
        ("files-tls-private-keys", &["chmod 00710 "]),
        ("files-journal-dirs", &["chmod 02755 "]),
        ("files-var-log-dir", &["chmod 00775 ", "chmod 00755 "]),
    ] {
        let check = get(&library, id);
        for command in commands {
            assert!(check.advice().contains(command), "{id} {command}");
        }
    }
}

/// A cut list of files proves a finding on its whole lines, and is never clean.
#[test]
fn a_cut_list_of_files_is_never_clean() {
    let library = built_in();
    let check = get(&library, "files-bin-dirs");
    let run = |value: &str| {
        let read = (key(Fact::GlobMeta, &["bin_dirs"]), partial(value));
        evaluate(&check, Some("debian 13"), &[read], &[])
    };
    let clean = "/usr/bin directory 0755 root root";
    let bad = "/usr/local/bin directory 0757 root root";
    let e = run(&format!("{clean}\n{bad}\n/usr/sb"));
    assert_eq!(e.state, library::State::Finding);
    let keys: Vec<&str> = e.items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(keys, ["/usr/local/bin"]);
    // The last line can be cut, so it proves nothing.
    for value in [format!("{clean}\n{bad}"), format!("{clean}\n{clean}")] {
        let e = run(&value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
        assert!(e.items.is_empty());
    }
}

/// An item of `file_meta` is the argument of the read, and one of `glob_meta` a path.
#[test]
fn items_of_the_files_checks() {
    let library = built_in();
    for (id, fits, refused) in [
        (
            "files-passwd",
            "passwd",
            ["/etc/passwd", "shadow", "file", "root", "file_meta", ""],
        ),
        (
            "files-hosts-equiv",
            "hosts_equiv",
            [
                "/etc/hosts.equiv",
                "passwd",
                "file",
                "root",
                "file_meta",
                "",
            ],
        ),
        (
            "files-bin-dirs",
            "/usr/local/bin",
            ["bin_dirs", "bin", "link", "root", "glob_meta", ""],
        ),
    ] {
        let check = get(&library, id);
        assert!(check.can_have_item(Some(fits)), "{id}");
        for key in refused {
            assert!(!check.can_have_item(Some(key)), "{id} {key:?}");
        }
        assert!(!check.can_have_item(None), "{id}");
    }
}
