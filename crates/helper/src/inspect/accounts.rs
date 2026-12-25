//! The reads of `account_state`, `accounts` and `groups`. `account_state` runs programs, and the
//! other two read the account files and run none.

use std::time::UNIX_EPOCH;

use protocol::parse::{passwd_shadow, shell_settings};
use protocol::tables::Program;

use super::{Cannot, Host, LOGIN_DEFS, exit_code, optional, required, run_ok, stat};

/// The files that `accounts`, `groups` and `root_path` read.
pub(super) const PASSWD: &str = "/etc/passwd";

/// The password states and the aging fields of `accounts`.
pub(super) const SHADOW: &str = "/etc/shadow";

/// The groups.
pub(super) const GROUP: &str = "/etc/group";

pub(super) fn passwd(host: &dyn Host) -> Result<Vec<passwd_shadow::Account>, Cannot> {
    Ok(passwd_shadow::passwd(&required(host, PASSWD)?)?)
}

pub(super) fn groups(host: &dyn Host) -> Result<Vec<passwd_shadow::Group>, Cannot> {
    Ok(passwd_shadow::group(&required(host, GROUP)?)?)
}

/// Today, in days since 1970-01-01.
fn today(host: &dyn Host) -> Result<u64, Cannot> {
    let since = host
        .now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Cannot::new("date failed"))?;
    Ok(since.as_secs() / 86_400)
}

pub(super) fn account_state(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    match exit_code(host, Program::Getent, &["passwd", name]).0 {
        Some(0) => {}
        Some(2) => return Ok("absent".to_string()),
        _ => return Err(Cannot::new("getent failed")),
    }
    let status = run_ok(host, Program::Passwd, &["-S", name], "passwd -S failed")?;
    let letter = passwd_shadow::status_letter(&status, name)?;
    const EXPIRY: &str = "cannot read the expiry date";
    let shadow = run_ok(host, Program::Getent, &["shadow", name], EXPIRY)?;
    let expiry = passwd_shadow::expiry(&shadow, name).map_err(|_| Cannot::new(EXPIRY))?;
    Ok(passwd_shadow::account_state(letter, expiry, today(host)?).to_string())
}

pub(super) fn accounts(host: &dyn Host) -> Result<String, Cannot> {
    let context = passwd_shadow::AccountContext {
        shadow: &passwd_shadow::shadow(&required(host, SHADOW)?)?,
        groups: &groups(host)?,
        uid_min: shell_settings::uid_min(&optional(host, LOGIN_DEFS)?)?,
        today: today(host)?,
    };
    Ok(passwd_shadow::accounts_value(
        &passwd(host)?,
        &context,
        |home| stat(host, home),
    )?)
}

pub(super) fn groups_value(host: &dyn Host) -> Result<String, Cannot> {
    Ok(passwd_shadow::groups_value(&groups(host)?)?)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;
    use std::time::Duration;

    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    fn account(name: &str, letter: &str, field8: &str) -> Fake {
        Fake::new()
            .program(
                &format!("getent passwd {name}"),
                0,
                &format!("{name}:x:1000:1000::/home/{name}:/bin/sh\n"),
            )
            .program(
                &format!("passwd -S {name}"),
                0,
                &format!("{name} {letter} 2026-01-01 0 99999 7 -1\n"),
            )
            .program(
                &format!("getent shadow {name}"),
                0,
                &format!("{name}:seawall-fixture-secret-0:20000:0:99999:7::{field8}:\n"),
            )
    }

    #[test]
    fn account_state_reads_the_fixtures() {
        let mut count = 0;
        for machine in MACHINES {
            for name in fixture_names("passwd_shadow", &format!("{machine}.passwd-S.")) {
                let user = name.rsplit('.').next().unwrap();
                let fake = Fake::new()
                    .program(&format!("getent passwd {user}"), 0, "x\n")
                    .program(
                        &format!("passwd -S {user}"),
                        0,
                        &fixture("passwd_shadow", &name),
                    )
                    .program(
                        &format!("getent shadow {user}"),
                        0,
                        &fixture("passwd_shadow", &format!("{machine}.shadow.{user}")),
                    );
                let value = fake.read(Fact::AccountState, Some(user)).unwrap();
                assert_eq!(value, "unlocked", "{name}");
                assert!(!value.contains("seawall-fixture-secret"));
                count += 1;
            }
        }
        assert_eq!(count, 6);
    }

    #[test]
    fn account_state_values() {
        let today = 20_806;
        assert_eq!(
            account("admin", "L", "1")
                .read(Fact::AccountState, Some("admin"))
                .unwrap(),
            "locked"
        );
        assert_eq!(
            account("admin", "L", &today.to_string())
                .read(Fact::AccountState, Some("admin"))
                .unwrap(),
            "locked"
        );
        for (letter, field8) in [
            ("L", "20807"),
            ("L", ""),
            ("L", "0"),
            ("P", "1"),
            ("NP", "1"),
        ] {
            assert_eq!(
                account("admin", letter, field8)
                    .read(Fact::AccountState, Some("admin"))
                    .unwrap(),
                "unlocked",
                "{letter} {field8}"
            );
        }
        let absent = Fake::new().program("getent passwd guest", 2, "");
        assert_eq!(
            absent.read(Fact::AccountState, Some("guest")).unwrap(),
            "absent"
        );
    }

    #[test]
    fn account_state_reasons() {
        for fake in [
            Fake::new(),
            Fake::new().program("getent passwd admin", 1, ""),
            Fake::new().program("getent passwd admin", 127, ""),
            Fake::new().signal("getent passwd admin"),
        ] {
            assert_eq!(
                fake.read(Fact::AccountState, Some("admin")).unwrap_err(),
                "getent failed"
            );
        }
        let fail = |fake: Fake| fake.read(Fact::AccountState, Some("admin")).unwrap_err();
        let mut f = account("admin", "L", "1");
        f.programs.remove("passwd -S admin");
        assert_eq!(fail(f), "passwd -S failed");
        assert_eq!(
            fail(account("admin", "L", "1").program("passwd -S admin", 0, "root L\n")),
            "passwd -S printed an unexpected form"
        );
        assert_eq!(
            fail(account("admin", "L", "1").program("getent shadow admin", 2, "")),
            "cannot read the expiry date"
        );
        assert_eq!(
            fail(account("admin", "L", "1x")),
            "cannot read the expiry date"
        );
        assert_eq!(
            fail(account("admin", "L", "1234567890")),
            "cannot read the expiry date"
        );
        let mut before = account("admin", "L", "1");
        before.now = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(fail(before), "date failed");
    }

    #[test]
    fn accounts_and_groups_read_the_fixtures() {
        for distribution in DISTRIBUTIONS {
            let fake = clean_machine(distribution);
            let read = |fact: Fact| {
                let value = fake.read(fact, None).unwrap();
                assert!(!value.contains("seawall-fixture-secret"), "{value}");
                value
            };
            let accounts = read(Fact::Accounts);
            assert!(
                accounts.starts_with(
                    "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0700 yes yes\n\
                     daemon 1 1 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes 0755 yes root\n"
                ),
                "{accounts}"
            );
            assert!(read(Fact::Groups).starts_with("root 0 -\ndaemon 1 -\n"));
        }
    }

    #[test]
    fn accounts_and_groups_with_a_file_that_cannot_be_read() {
        file_errors(&[
            (Fact::Accounts, &[PASSWD, SHADOW, GROUP], &[LOGIN_DEFS]),
            (Fact::Groups, &[GROUP], &[]),
        ]);
    }

    #[test]
    fn accounts_with_no_login_defs() {
        let fake = Fake::new()
            .file(PASSWD, "a:x:999:0::/a:/bin/sh\nb:x:1000:0::/b:/bin/sh\n")
            .file(SHADOW, "")
            .file(GROUP, "root:x:0:\n")
            .directory("/", 0o755, 0, 0);
        let accounts = fake.read(Fact::Accounts, None).unwrap();
        let system: Vec<&str> = accounts
            .lines()
            .map(|l| l.split(' ').nth(13).unwrap())
            .collect();
        assert_eq!(system, ["yes", "no"]);
    }

    #[test]
    fn accounts_homes_and_dates() {
        let machine = |passwd: &str| {
            Fake::new()
                .file(PASSWD, passwd)
                .file(SHADOW, "a:h:20806::::::\nb:h:20807::::::\n")
                .file(GROUP, "g:x:5:\n")
        };
        // The clock of the fake host is on day 20806.
        let fake = machine(
            "a:x:7:5::/home/a:/s\nb:x:8:5::/home/b:/s\nc:x:9:5::/home/c:/s\nd:x:9:5:::/s\ne:x:9:5::e:/s\n",
        )
        .directory("/home/a", 0o750, 7, 5)
        .directory("/home/b", 0o2777, 7, 5);
        assert_eq!(
            fake.read(Fact::Accounts, None).unwrap(),
            "a 7 5 /s set -1 -1 -1 -1 -1 no yes 0750 yes yes\n\
             b 8 5 /s set -1 -1 -1 -1 -1 yes yes 2777 yes no\n\
             c 9 5 /s locked -1 -1 -1 -1 -1 no yes absent yes -\n\
             d 9 5 /s locked -1 -1 -1 -1 -1 no yes absent yes -\n\
             e 9 5 /s locked -1 -1 -1 -1 -1 no yes absent yes -"
        );
        // An empty and a relative home get no stat.
        let homes = ["/home/a", "/home/b", "/home/c"].map(PathBuf::from);
        assert_eq!(*fake.stated.borrow(), homes);
        let mut early = machine("a:x:7:5::/a:/s\n");
        early.now = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(early.read(Fact::Accounts, None).unwrap_err(), "date failed");
    }

    #[test]
    fn a_home_whose_stat_fails_is_unreadable() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::Error::from(rustix::io::Errno::LOOP).kind(),
        ] {
            let fake = clean_machine("debian-13")
                .stat_error("/var/mail", kind)
                .stat_error("/usr/sbin", kind);
            // A home that cannot be read changes the line of its account only.
            let clean = clean_machine("debian-13")
                .read(Fact::Accounts, None)
                .unwrap();
            let value = fake.read(Fact::Accounts, None).unwrap();
            let changed: Vec<(&str, &str)> = clean
                .lines()
                .zip(value.lines())
                .filter(|(before, after)| before != after)
                .collect();
            assert_eq!(value.lines().count(), clean.lines().count());
            assert_eq!(
                changed.iter().map(|(_, after)| *after).collect::<Vec<_>>(),
                [
                    "daemon 1 1 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes unreadable yes -",
                    "mail 8 8 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes unreadable yes -",
                ]
            );
        }
    }

    #[test]
    fn the_output_limit_of_accounts_and_groups() {
        // A line of 64 bytes with its line feed.
        let group = |i: usize| format!("g{i:05}:x:1:{}\n", "m".repeat(54));
        let machine = |n: usize| Fake::new().file(GROUP, &(0..n).map(group).collect::<String>());
        let value = machine(4096).read(Fact::Groups, None).unwrap();
        assert_eq!(value.len() + 1, 256 * 1024);
        assert_eq!(
            machine(4097).read(Fact::Groups, None).unwrap_err(),
            "the value has an unexpected form"
        );
        let passwd: String = (0..6000)
            .map(|i| format!("a{i}:x:{i}:0::/:/bin/sh\n"))
            .collect();
        let fake = Fake::new()
            .file(PASSWD, &passwd)
            .file(SHADOW, "")
            .file(GROUP, "g:x:0:\n");
        assert_eq!(
            fake.read(Fact::Accounts, None).unwrap_err(),
            "the value has an unexpected form"
        );
    }
}
