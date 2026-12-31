//! The checks of `cron`, on values of their facts.

use crate::common;

use checks::{Fact, NoPlan, ReadOutcome, State};

use common::{built_in, complete, evaluate, failed, get, item, key, partial, state_of};

/// The reversible checks of `cron`. The helper performs none of their steps yet.
const CRON_FIXES: [&str; 9] = [
    "at-files-perms",
    "cron-active",
    "cron-allow-perms",
    "cron-crontab-perms",
    "cron-d-perms",
    "cron-daily-perms",
    "cron-hourly-perms",
    "cron-monthly-perms",
    "cron-weekly-perms",
];

/// Asserts the state and the item keys of a built-in check that makes one read, on each
/// release.
fn assert_state(id: &str, value: &str, state: State, keys: &[&str]) {
    let check = get(&built_in(), id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), 1, "{id}");
    for distribution in check.distributions() {
        let (got, reason, items) = state_of(&check, distribution, &[(reads[0].clone(), value)]);
        assert_eq!((got, reason), (state, None), "{id} {value:?}");
        assert_eq!(items, keys, "{id} {value:?}");
    }
}

#[test]
fn cron_file_checks() {
    // The path id, whether it is a folder, the widest mode, a mode that is over it and whether the
    // group must be root.
    for (id, path, folder, widest, over, root_group) in [
        (
            "cron-allow-perms",
            "cron_allow",
            false,
            "0640",
            "0644",
            false,
        ),
        ("cron-crontab-perms", "crontab", false, "0600", "0601", true),
        ("cron-d-perms", "cron_d", true, "0700", "0750", true),
        ("cron-daily-perms", "cron_daily", true, "0700", "0750", true),
        (
            "cron-hourly-perms",
            "cron_hourly",
            true,
            "0700",
            "0750",
            true,
        ),
        (
            "cron-monthly-perms",
            "cron_monthly",
            true,
            "0700",
            "0750",
            true,
        ),
        (
            "cron-weekly-perms",
            "cron_weekly",
            true,
            "0700",
            "0750",
            true,
        ),
    ] {
        assert_eq!(
            get(&built_in(), id).needed_reads(),
            [key(Fact::FileMeta, &[path])],
            "{id}"
        );
        let kind = if folder { "directory" } else { "file" };
        let clean = |meta: &str| assert_state(id, meta, State::Clean, &[]);
        // The item has the path id as its key, and a value that two reads find is one item.
        let finding = |meta: &str| assert_state(id, meta, State::Finding, &[path]);
        clean("absent");
        for mode in [widest, "0400", "0000"] {
            clean(&format!("{kind} {mode} root root"));
        }
        for mode in [over, "0755", "0666", "1700", "4600", "0002"] {
            finding(&format!("{kind} {mode} root root"));
        }
        // What is behind a link is not read, so a link is a finding whatever it points to.
        finding("link 0777 root root");
        finding(&format!("{kind} {widest} daemon root"));
        finding(&format!("{kind} {over} daemon crontab"));
        let group = format!("{kind} {widest} root crontab");
        if root_group {
            finding(&group);
        } else {
            clean(&group);
        }
    }
}

#[test]
fn at_files_check() {
    let id = "at-files-perms";
    let (allow, deny) = ("/etc/at.allow", "/etc/at.deny");
    assert_state(id, "absent", State::Clean, &[]);
    // The check does not judge the group. at-allow-exists does, for at.allow.
    for group in ["daemon", "root"] {
        let value = format!("{allow} file 0640 root {group}\n{deny} file 0600 root {group}");
        assert_state(id, &value, State::Clean, &[]);
    }
    for (value, keys) in [
        (format!("{deny} file 0644 root daemon"), &[deny][..]),
        (format!("{deny} file 1640 root daemon"), &[deny]),
        (format!("{deny} file 0640 daemon daemon"), &[deny]),
        (
            format!("{allow} file 0640 root daemon\n{deny} file 0666 root daemon"),
            &[deny],
        ),
        (format!("{allow} link 0777 root root"), &[allow]),
        // The items of the mode come before those of the owner.
        (
            format!("{allow} file 0640 daemon daemon\n{deny} file 0666 root daemon"),
            &[deny, allow],
        ),
    ] {
        assert_state(id, &value, State::Finding, keys);
    }
    // Only the complete lines of a value that was cut count.
    let check = get(&built_in(), id);
    let run = |value: String| {
        let reads = [(key(Fact::GlobMeta, &["at_files"]), partial(&value))];
        evaluate(&check, Some("debian 13"), &reads, &[])
    };
    let e = run(format!("{allow} file 0666 root daemon\n{deny} file 06"));
    assert_eq!(e.state, State::Finding);
    assert_eq!(
        e.items,
        [item(allow, &[allow, "file", "0666", "root", "daemon"])]
    );
    let e = run(format!("{allow} file 0640 root daemon\n{deny} file 0666"));
    assert_eq!(e.state, State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("output_limit"));
}

#[test]
fn cron_active_check() {
    let id = "cron-active";
    assert_state(id, "enabled active", State::Clean, &[]);
    // A server without cron runs no job late.
    assert_state(id, "not-found", State::Clean, &[]);
    // With the value of a masked unit: on Ubuntu 22.04, a removal of cron without a purge masks it.
    for value in [
        "masked inactive",
        "enabled inactive",
        "disabled active",
        "disabled inactive",
        "enabled failed",
    ] {
        assert_state(id, value, State::Finding, &["cron.service"]);
    }
}

#[test]
fn allow_list_checks() {
    let id = "cron-allow-exists";
    assert_state(id, "absent", State::Finding, &["cron_allow"]);
    // The check reads only whether the file is there.
    assert_state(id, "file 0666 root root", State::Clean, &[]);

    let check = get(&built_in(), "at-allow-exists");
    let list = key(Fact::FileMeta, &["at_allow"]);
    let package = key(Fact::PackageVersion, &["at"]);
    let files = key(Fact::GlobMeta, &["at_files"]);
    assert_eq!(
        check.needed_reads(),
        [list.clone(), package.clone(), files.clone()]
    );
    let run = |file: ReadOutcome, version: ReadOutcome, both: ReadOutcome| {
        let reads = [
            (list.clone(), file),
            (package.clone(), version),
            (files.clone(), both),
        ];
        evaluate(&check, Some("ubuntu 24.04"), &reads, &[])
    };
    let present = "file 0640 root daemon";
    let (installed, missing) = ("3.2.5-2.1ubuntu3", "not-installed");
    let deny = "/etc/at.deny file 0640 root daemon";
    let allow = "/etc/at.allow file 0640 root daemon";
    let both = format!("{allow}\n{deny}");
    let e = run(complete("absent"), complete(installed), complete(deny));
    assert_eq!(e.state, State::Finding);
    assert_eq!(
        e.items,
        [
            item("at_allow", &["absent"]),
            item("at", &[installed]),
            item("at_files", &[deny])
        ]
    );
    for (file, version, files) in [
        // With neither file, only root can schedule a job.
        ("absent", installed, "absent"),
        ("absent", missing, deny),
        ("absent", missing, "absent"),
        (present, installed, &both),
        (present, installed, allow),
        (present, missing, &both),
        (present, missing, allow),
    ] {
        let e = run(complete(file), complete(version), complete(files));
        assert_eq!(e.state, State::Clean, "{file} {version} {files}");
    }
    // at ignores a list that the group daemon cannot read, and follows at.deny. The kernel gives an
    // owner only the owner bits, so the user daemon cannot read its own file at 0040. A link is not
    // read.
    for file in [
        "file 0640 root root",
        "file 0600 root daemon",
        "file 0400 root daemon",
        "file 0000 root daemon",
        "file 0040 daemon daemon",
        "file 0640 daemon daemon",
        "file 0640 games daemon",
        "link 0777 root root",
    ] {
        let both = format!("/etc/at.allow {file}\n{deny}");
        let e = run(complete(file), complete(installed), complete(&both));
        assert_eq!(e.state, State::Finding, "{file}");
        assert_eq!(e.items[0].key, "at_allow", "{file}");
        let e = run(complete(file), complete(missing), complete(&both));
        assert_eq!(e.state, State::Clean, "{file}");
    }
    for mode in ["0640", "0440", "0240", "0040"] {
        let file = format!("file {mode} root daemon");
        let both = format!("/etc/at.allow {file}\n{deny}");
        let e = run(complete(&file), complete(installed), complete(&both));
        assert_eq!(e.state, State::Clean, "{file}");
    }
    let read_failed = || failed("read_failed");
    for e in [
        run(read_failed(), complete(installed), complete(deny)),
        run(complete("absent"), read_failed(), complete(deny)),
        run(complete("absent"), complete(installed), read_failed()),
    ] {
        assert_eq!(e.state, State::CheckFailed);
        assert_eq!(e.reason.as_deref(), Some("read_failed"));
    }
    // A value that was cut does not prove that a file is there.
    let e = run(complete("absent"), complete(installed), partial(&both));
    assert_eq!(e.state, State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("output_limit"));
}

/// The advice for each folder clears the setgid bit, which is a finding too. `chmod` with four digits
/// keeps that bit on a folder.
#[test]
fn the_advice_for_each_cron_folder_clears_the_special_bits() {
    let library = built_in();
    for name in [
        "cron.d",
        "cron.daily",
        "cron.hourly",
        "cron.monthly",
        "cron.weekly",
    ] {
        let id = format!("{}-perms", name.replace('.', "-"));
        let command = format!("chmod 00700 /etc/{name}.");
        assert!(get(&library, &id).advice().contains(&command), "{id}");
    }
}

/// The fixes of `cron` are steps that the helper does not perform yet, so no finding gets a plan.
#[test]
fn the_cron_checks_give_no_plan() {
    let library = built_in();
    for id in CRON_FIXES {
        let check = get(&library, id);
        assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
    }
    assert_eq!(get(&library, "cron-active").unit(), Some("cron"));
    for id in ["at-allow-exists", "cron-allow-exists"] {
        assert_eq!(get(&library, id).no_plan(), Some(NoPlan::HumanOnly), "{id}");
    }
}

/// A failed read of a file is never clean.
#[test]
fn a_cron_check_whose_read_fails_is_check_failed() {
    let library = built_in();
    for id in CRON_FIXES {
        let check = get(&library, id);
        let reads = [(check.needed_reads()[0].clone(), failed("read_failed"))];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!(e.state, State::CheckFailed, "{id}");
        assert_eq!(e.reason.as_deref(), Some("read_failed"), "{id}");
    }
}
