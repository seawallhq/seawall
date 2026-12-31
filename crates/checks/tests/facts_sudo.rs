//! The checks of `sudo`, on values of their facts.

use crate::common;

use checks::{Class, Fact, NoPlan, PlanInputs, ReadKey, ReadOutcome, State};

use common::{built_in, complete, evaluate, failed, get, item, key, pam_stack};

/// The state, the reason and the item keys of a check of `sudo` with this outcome of each read.
fn sudo_state(id: &str, reads: &[(ReadKey, ReadOutcome)]) -> (State, Option<String>, Vec<String>) {
    let e = evaluate(&get(&built_in(), id), Some("debian 13"), reads, &[]);
    let keys = e.items.into_iter().map(|i| i.key).collect();
    (e.state, e.reason, keys)
}

/// The key of the one read of a check of `sudo`, other than `su-restricted`.
fn sudo_read(id: &str) -> ReadKey {
    let reads = get(&built_in(), id).needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    reads[0].clone()
}

/// Each check of `sudo` that reads one fact, on its clean values and on the values that it finds,
/// with the item of each. The unset value of the fact is among them.
#[test]
fn the_sudo_checks_on_values() {
    const META: &str = "sudoers";
    const GLOBAL: &str = "sudo_defaults";
    type Row = (
        &'static str,
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    );
    let rows: [Row; 9] = [
        (
            "sudo-all-rules-listed",
            &[
                "none",
                "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers %admin ALL - ALL\n/etc/sudoers %sudo ALL:ALL - ALL",
                "/etc/sudoers.d/a guest ALL NOPASSWD /bin/ls",
            ],
            &[
                (
                    "/etc/sudoers %sudo ALL:ALL - ALL\n/etc/sudoers.d/a guest ALL - ALL",
                    "/etc/sudoers.d/a guest ALL - ALL",
                ),
                (
                    "/etc/sudoers root,guest ALL - ALL",
                    "/etc/sudoers root,guest ALL - ALL",
                ),
            ],
        ),
        (
            "sudo-installed",
            &["1.9.16p2-3", "1.9.15p5-3ubuntu5"],
            &[("not-installed", "sudo")],
        ),
        (
            "sudo-logfile",
            &[
                "logfile /var/log/sudo.log all",
                "logfile /x all\nuse_pty - all",
                "logfile /x all\nlogfile /y user",
            ],
            &[
                ("none", GLOBAL),
                ("use_pty - all", GLOBAL),
                ("!logfile - all", GLOBAL),
                ("logfile /x user", GLOBAL),
                ("logfile set all", GLOBAL),
                ("logfile - all", GLOBAL),
                ("!logfile - all\nlogfile set all", GLOBAL),
                ("!logfile - all\nlogfile /x user", GLOBAL),
                ("!logfile - user\nlogfile /x all", "!logfile"),
                ("!logfile - command\nlogfile /x all", "!logfile"),
            ],
        ),
        (
            "sudo-no-authenticate",
            &[
                "none",
                "authenticate - all",
                "!exempt_group - all\nuse_pty - all",
            ],
            &[
                ("!authenticate - all", "!authenticate"),
                ("!authenticate - user\nuse_pty - all", "!authenticate"),
                ("exempt_group set all\nuse_pty - all", "exempt_group"),
            ],
        ),
        (
            "sudo-nopasswd-rules",
            &[
                "none",
                "/etc/sudoers root ALL:ALL - ALL",
                "/etc/sudoers.d/a guest ALL PASSWD ALL",
            ],
            &[
                (
                    "/etc/sudoers.d/a guest ALL NOPASSWD ALL",
                    "/etc/sudoers.d/a guest ALL NOPASSWD ALL",
                ),
                (
                    "/etc/sudoers.d/a guest - NOEXEC,NOPASSWD /bin/ls",
                    "/etc/sudoers.d/a guest - NOEXEC,NOPASSWD /bin/ls",
                ),
            ],
        ),
        (
            "sudo-timestamp-timeout",
            &[
                "none",
                "use_pty - all",
                "timestamp_timeout 15 all",
                "timestamp_timeout 0 all",
            ],
            &[
                ("timestamp_timeout 16 all", "timestamp_timeout"),
                ("timestamp_timeout -1 all", "timestamp_timeout"),
                ("timestamp_timeout 60 user", "timestamp_timeout"),
            ],
        ),
        (
            "sudo-use-pty",
            &["use_pty - all", "use_pty - all\nuse_pty - user"],
            &[
                ("none", GLOBAL),
                ("env_reset - all", GLOBAL),
                ("!use_pty - all", GLOBAL),
                ("use_pty - user", GLOBAL),
                ("!use_pty - all\nuse_pty set all", GLOBAL),
                ("!use_pty - user\nuse_pty - all", "!use_pty"),
                ("!use_pty - host\nuse_pty - all", "!use_pty"),
                ("!use_pty - runas\nuse_pty - all", "!use_pty"),
                ("!use_pty - command\nuse_pty - all", "!use_pty"),
            ],
        ),
        (
            "sudoers-dropin-perms",
            &[
                "absent",
                "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b file 0400 root adm",
                // sudo skips a folder.
                "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b directory 0755 guest root",
            ],
            &[
                (
                    "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b file 0640 root root",
                    "/etc/sudoers.d/b",
                ),
                ("/etc/sudoers.d/a file 0600 root root", "/etc/sudoers.d/a"),
                ("/etc/sudoers.d/a file 0440 guest root", "/etc/sudoers.d/a"),
                (
                    "/etc/sudoers.d/a file 0440 root root\n/etc/sudoers.d/b link 0777 root root",
                    "/etc/sudoers.d/b",
                ),
            ],
        ),
        (
            "sudoers-perms",
            &["absent", "file 0440 root root", "file 0400 root adm"],
            &[
                ("file 0640 root root", META),
                ("file 0600 root root", META),
                ("file 0440 guest root", META),
                ("link 0777 root root", META),
            ],
        ),
    ];
    for (id, clean, finding) in rows {
        let read = sudo_read(id);
        for value in clean {
            let got = sudo_state(id, &[(read.clone(), complete(value))]);
            assert_eq!(got, (State::Clean, None, vec![]), "{id} {value:?}");
        }
        for (value, item) in finding {
            let got = sudo_state(id, &[(read.clone(), complete(value))]);
            let want = (State::Finding, None, vec![item.to_string()]);
            assert_eq!(got, want, "{id} {value:?}");
        }
        // A read that failed is never clean, and neither is a fact that the helper does not know.
        for (reason, state) in [
            ("read_failed", State::CheckFailed),
            ("helper_too_old", State::NotChecked),
        ] {
            let got = sudo_state(id, &[(read.clone(), failed(reason))]);
            assert_eq!(got, (state, Some(reason.to_string()), vec![]), "{id}");
        }
    }
    // A timeout that sudo does not read as minutes.
    let read = sudo_read("sudo-timestamp-timeout");
    assert_eq!(
        sudo_state(
            "sudo-timestamp-timeout",
            &[(read, complete("timestamp_timeout set all"))]
        ),
        (
            State::CheckFailed,
            Some("unexpected_value".to_string()),
            vec![]
        )
    );
    // The complete lines of a partial value prove a finding and never a clean state.
    let read = sudo_read("sudoers-dropin-perms");
    for (mode, want) in [
        (
            "0644",
            (State::Finding, None, vec!["/etc/sudoers.d/a".to_string()]),
        ),
        (
            "0440",
            (State::CheckFailed, Some("read_failed".to_string()), vec![]),
        ),
    ] {
        let value = format!("/etc/sudoers.d/a file {mode} root root\n/etc/sudoers.d/b fi");
        let outcome = ReadOutcome::Partial {
            value,
            reason: "read_failed".to_string(),
        };
        let got = sudo_state("sudoers-dropin-perms", &[(read.clone(), outcome)]);
        assert_eq!(got, want, "{mode}");
    }
}

/// `su-restricted` on the stock stack of each distribution with rules added to its end, and on the
/// members of `sugroup`.
#[test]
fn su_is_restricted_to_one_empty_group() {
    let id = "su-restricted";
    let (su, groups) = (key(Fact::PamStack, &["su"]), key(Fact::Groups, &[]));
    assert_eq!(
        get(&built_in(), id).needed_reads(),
        [su.clone(), groups.clone()]
    );
    let run = |stack: ReadOutcome, members: ReadOutcome| {
        sudo_state(id, &[(su.clone(), stack), (groups.clone(), members)])
    };
    let clean = (State::Clean, None, vec![]);
    let finding = |item: &str| (State::Finding, None, vec![item.to_string()]);
    let good = "auth required pam_wheel.so use_uid,group=sugroup";
    let empty = "root 0 -\nsugroup 1000 -";
    for machine in ["debian-13", "ubuntu-24.04"] {
        let stock = pam_stack(machine, "su");
        let with = |rules: &str| complete(&format!("{stock}\n{rules}"));
        assert_eq!(run(complete(&stock), complete(empty)), finding("su"));
        assert_eq!(run(with(good), complete(empty)), clean, "{machine}");
        // An absent group lets nobody in: pam_wheel fails for every caller.
        assert_eq!(run(with(good), complete("root 0 -")), clean, "{machine}");
        assert_eq!(
            run(with(good), complete("root 0 -\nsugroup 1000 guest")),
            finding("sugroup"),
            "{machine}"
        );
        for rules in [
            "auth required pam_wheel.so use_uid",
            "auth required pam_wheel.so group=sugroup",
            "auth required pam_wheel.so use_uid,group=wheel",
            "auth sufficient pam_wheel.so use_uid,group=sugroup",
            "account required pam_wheel.so use_uid,group=sugroup",
            // A deny rule on an empty group blocks nobody.
            "auth required pam_wheel.so deny,use_uid,group=sugroup",
            // Members of another group come in without a password. The fact blanks `trust`.
            "auth sufficient pam_wheel.so <blanked>\nauth required pam_wheel.so use_uid,group=sugroup",
        ] {
            let got = run(with(rules), complete(empty));
            assert_eq!(got.0, State::Finding, "{machine} {rules}");
            assert_eq!(got.2.iter().filter(|k| *k != "su").count(), 0, "{rules}");
        }
    }
    let requisite = good.replace("required", "requisite");
    assert_eq!(run(complete(&requisite), complete(empty)), clean);
    for unset in ["absent", "none"] {
        assert_eq!(run(complete(unset), complete(empty)), finding("su"));
    }
    // One read that the helper does not know leaves the check open, unless the other read decides.
    let old = || failed("helper_too_old");
    let reason = |state, reason: &str| (state, Some(reason.to_string()), vec![]);
    assert_eq!(
        run(complete(good), old()),
        reason(State::NotChecked, "helper_too_old")
    );
    assert_eq!(
        run(old(), complete("sugroup 1000 guest")),
        finding("sugroup")
    );
    assert_eq!(
        run(failed("read_failed"), old()),
        reason(State::CheckFailed, "read_failed")
    );
}

/// The fixes of `sudo` are steps that the helper does not perform yet, so no finding gets a plan.
#[test]
fn the_sudo_checks_give_no_plan() {
    let library = built_in();
    for check in library.profile("strict").unwrap() {
        if check.area() != "sudo" {
            continue;
        }
        let id = check.id();
        let want = if check.class() == Class::Reversible {
            NoPlan::NotYetAvailable
        } else {
            NoPlan::HumanOnly
        };
        assert_eq!(check.no_plan(), Some(want), "{id}");
        assert!(!check.step_is_performed(), "{id}");
        assert_eq!(
            check.plan(&item("x", &["x"]), &PlanInputs::default()),
            Err(want),
            "{id}"
        );
    }
}

/// A setting that is off for two narrower scopes gives two items with one key, each with the fields of
/// its line. The two reads never give an item for the same line.
#[test]
fn a_setting_that_is_off_for_a_narrower_scope_is_an_item() {
    for (id, on, off) in [
        ("sudo-use-pty", "use_pty - all", "!use_pty"),
        ("sudo-logfile", "logfile /x all", "!logfile"),
    ] {
        let items = |value: &str| {
            let e = evaluate(
                &get(&built_in(), id),
                Some("debian 13"),
                &[(sudo_read(id), complete(value))],
                &[],
            );
            assert_eq!(e.state, State::Finding, "{id} {value}");
            e.items
        };
        let (host, user) = (
            item(off, &[off, "-", "host"]),
            item(off, &[off, "-", "user"]),
        );
        let value = format!("{off} - host\n{off} - user\n{on}");
        assert_eq!(items(&value), [host.clone(), user.clone()], "{id}");
        // Off for everyone and for one user: the item of the read, and the item of the line.
        let value = format!("{off} - all\n{off} - user");
        let both = items(&value);
        assert_eq!(both.len(), 2, "{id}");
        assert_eq!(both[0].key, "sudo_defaults", "{id}");
        assert_eq!(both[1], user, "{id}");
    }
}

/// The lines as they stand in the files, through the parser of the helper: a later line for the same
/// user decides, in both directions, and a line for a list that overlaps in part does not.
#[test]
fn the_last_line_for_a_user_decides() {
    for (id, on, off) in [
        ("sudo-use-pty", "use_pty", "!use_pty"),
        ("sudo-logfile", "logfile=/x", "!logfile"),
    ] {
        for (lines, want) in [
            (vec![("", on), (":guest", off)], State::Finding),
            (
                vec![("", on), (":guest", off), (":guest", on)],
                State::Clean,
            ),
            (
                vec![("", on), (":guest", on), (":guest", off)],
                State::Finding,
            ),
            (vec![(":guest", off), ("", on)], State::Clean),
            (vec![(":guest", on), ("", off)], State::Finding),
            (vec![("!/bin/a", off), ("", on)], State::Finding),
            (
                vec![("", on), (":guest, bob", off), (":guest", on)],
                State::Finding,
            ),
        ] {
            let text: String = lines
                .iter()
                .map(|(list, setting)| format!("Defaults{list} {setting}\n"))
                .collect();
            let value = protocol::parse::sudoers::defaults(&text).unwrap();
            let (state, reason, _) = sudo_state(id, &[(sudo_read(id), complete(&value))]);
            assert_eq!((state, reason), (want, None), "{id} {text}");
        }
    }
    // sudo skips the second line, so the first one is in force and stays a finding.
    for (id, first, refused) in [
        ("sudo-use-pty", "!use_pty", "use_pty=1"),
        ("sudo-logfile", "!logfile", "logfile=rel"),
        ("sudo-no-authenticate", "!authenticate", "authenticate=foo"),
        ("sudo-no-authenticate", "exempt_group=g", "exempt_group"),
        (
            "sudo-timestamp-timeout",
            "timestamp_timeout=60",
            "timestamp_timeout=abc",
        ),
    ] {
        for (list, later) in [(":guest", ":guest"), (":guest", ""), ("", "")] {
            let text = format!(
                "Defaults use_pty, logfile=/x\nDefaults{list} {first}\nDefaults{later} {refused}\n"
            );
            let value = protocol::parse::sudoers::defaults(&text).unwrap();
            let (state, reason, _) = sudo_state(id, &[(sudo_read(id), complete(&value))]);
            assert_eq!((state, reason), (State::Finding, None), "{id} {text}");
        }
    }
}

/// Two reads of one file give one item.
#[test]
fn two_reads_of_one_file_give_one_item() {
    let e = evaluate(
        &get(&built_in(), "sudoers-perms"),
        Some("debian 13"),
        &[(sudo_read("sudoers-perms"), complete("file 0644 guest root"))],
        &[],
    );
    // Both reads find the file, and the one item stays one.
    assert_eq!(
        e.items,
        [item("sudoers", &["file", "0644", "guest", "root"])]
    );
}
