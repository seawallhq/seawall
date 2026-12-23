//! The reads of `root_path`, `shell_settings` and `shells`: the files that a login reads. No
//! program runs.

use std::path::{Path, PathBuf};

use protocol::parse::{FileMeta, passwd_shadow, shell_settings};

use super::accounts::{groups, passwd};
use super::{Cannot, Host, LOGIN_DEFS, existing, optional, stat};
use crate::fsops::FsError;

/// The login shells.
pub(super) const SHELLS: &str = "/etc/shells";

/// The `PATH` that `pam_env` sets.
pub(super) const ENVIRONMENT: &str = "/etc/environment";

/// The files of a login shell, for `shell_settings`.
pub(super) const PROFILE: &str = "/etc/profile";

/// The file that `/etc/profile` sources in bash.
pub(super) const BASH_BASHRC: &str = "/etc/bash.bashrc";

/// The files that `/etc/profile` sources in its loop.
pub(super) const PROFILE_D: &str = "/etc/profile.d/*.sh";

/// Root's files that a login bash looks for. It reads the first that exists.
const ROOT_PROFILES: [&str; 3] = ["/root/.bash_profile", "/root/.bash_login", "/root/.profile"];

/// The file that root's profile sources.
pub(super) const ROOT_BASHRC: &str = "/root/.bashrc";

/// The most links that [`nearest_folder`] follows, as many as the kernel does for one path.
const MAX_LINKS: usize = 40;

/// The metadata after links of the nearest folder above `path` that exists: a user who can write to
/// it can make the absent `path`. A link to nothing leads to the place that it names, because that
/// is where the missing folder would be. `None` when there is no such folder, or too many links.
fn nearest_folder(host: &dyn Host, path: &str) -> Result<Option<FileMeta>, FsError> {
    // Without a slash at its end, a path names the link itself.
    let mut path: PathBuf = Path::new(path).components().collect();
    let mut links = 0;
    loop {
        if let Some(target) = host.read_link(&path)? {
            links += 1;
            if links > MAX_LINKS {
                return Ok(None);
            }
            // An absolute target takes the place of the whole path.
            path.pop();
            path = path.join(target).components().collect();
        } else if !path.pop() {
            return Ok(None);
        }
        if let Some(meta) = stat(host, &path)? {
            return Ok(Some(meta));
        }
    }
}

pub(super) fn root_path(host: &dyn Host) -> Result<String, Cannot> {
    let unreadable = || Cannot::new("a folder of PATH cannot be read");
    let (accounts, groups) = (passwd(host)?, groups(host)?);
    let folders =
        shell_settings::root_folders(&optional(host, LOGIN_DEFS)?, &optional(host, ENVIRONMENT)?)?;
    shell_settings::root_path_value(
        &folders,
        |folder| stat(host, folder).map_err(|_| unreadable()),
        |folder| {
            nearest_folder(host, folder)
                .ok()
                .flatten()
                .ok_or_else(unreadable)
        },
        |uid| passwd_shadow::owner_name(&accounts, uid),
        |gid| passwd_shadow::group_name(&groups, gid),
    )
}

pub(super) fn shell_settings(host: &dyn Host) -> Result<String, Cannot> {
    let mut files = shell_settings::LoginFiles {
        profile: optional(host, PROFILE)?,
        bash_bashrc: optional(host, BASH_BASHRC)?,
        root_bashrc: optional(host, ROOT_BASHRC)?,
        ..Default::default()
    };
    // With no match, the expansion gives the pattern itself, which is a missing file.
    for path in host.glob(PROFILE_D) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match host.read_config(&path) {
            Ok(text) => files.profile_d.push((name.into_owned(), text)),
            Err(e) if e.is_missing() => {}
            Err(_) => return Err(Cannot::new("a file of /etc/profile.d cannot be read")),
        }
    }
    for path in ROOT_PROFILES {
        if let Some(text) = existing(host, path)? {
            files.root_profile = text;
            break;
        }
    }
    Ok(shell_settings::shell_settings(&files))
}

pub(super) fn shells(host: &dyn Host) -> Result<String, Cannot> {
    Ok(shell_settings::shells(&optional(host, SHELLS)?))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use protocol::batch::{self, EntryStatus};
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::accounts::{GROUP, PASSWD, SHADOW};
    use crate::inspect::testing::*;

    #[test]
    fn the_login_facts_read_the_fixtures() {
        for distribution in DISTRIBUTIONS {
            let fake = clean_machine(distribution);
            let read = |fact: Fact| {
                let value = fake.read(fact, None).unwrap();
                assert!(!value.contains("seawall-fixture-secret"), "{value}");
                value
            };
            assert!(read(Fact::Shells).starts_with("/bin/sh\n/usr/bin/sh\n"));
            let mut path = "/usr/local/sbin directory 0755 root root\n\
                            /usr/local/bin directory 0755 root root\n\
                            /usr/sbin directory 0755 root root\n\
                            /usr/bin directory 0755 root root\n\
                            /sbin directory 0755 root root\n\
                            /bin directory 0755 root root"
                .to_string();
            if distribution == "ubuntu-24.04" {
                path += "\n/usr/games absent 0755 root root\n\
                         /usr/local/games absent 0755 root root\n\
                         /snap/bin absent 0755 root root";
            }
            assert_eq!(read(Fact::RootPath), path, "{distribution}");
            assert_eq!(
                read(Fact::ShellSettings),
                "umask_system unset -\numask_root unset -\ntmout unset not-readonly"
            );
        }
    }

    #[test]
    fn the_login_facts_with_a_file_that_cannot_be_read() {
        file_errors(&[
            (Fact::Shells, &[], &[SHELLS]),
            (Fact::RootPath, &[PASSWD, GROUP], &[LOGIN_DEFS, ENVIRONMENT]),
            (
                Fact::ShellSettings,
                &[],
                &[PROFILE, BASH_BASHRC, ROOT_BASHRC, "/root/.profile"],
            ),
        ]);
    }

    #[test]
    fn the_login_facts_with_no_optional_file() {
        let fake = Fake::new()
            .file(PASSWD, "a:x:999:0::/a:/bin/sh\nb:x:1000:0::/b:/bin/sh\n")
            .file(SHADOW, "")
            .file(GROUP, "root:x:0:\n")
            .directory("/", 0o755, 0, 0);
        assert_eq!(fake.read(Fact::Shells, None).unwrap(), "none");
        // The built-in folders of su and login, which this host does not have.
        assert_eq!(
            fake.read(Fact::RootPath, None).unwrap(),
            [
                "/usr/local/sbin",
                "/usr/local/bin",
                "/usr/sbin",
                "/usr/bin",
                "/sbin",
                "/bin"
            ]
            .map(|folder| format!("{folder} absent 0755 root root"))
            .join("\n")
        );
        assert_eq!(
            fake.read(Fact::ShellSettings, None).unwrap(),
            "umask_system unset -\numask_root unset -\ntmout unset not-readonly"
        );
    }

    #[test]
    fn a_folder_whose_stat_fails_is_not_guessed() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::Error::from(rustix::io::Errno::LOOP).kind(),
        ] {
            let fake = clean_machine("debian-13")
                .stat_error("/var/mail", kind)
                .stat_error("/usr/sbin", kind);
            assert_eq!(
                fake.read(Fact::RootPath, None).unwrap_err(),
                "a folder of PATH cannot be read"
            );
            // The other entries of a batch still print.
            let out = run_batch(
                &fake,
                &[entry(Fact::RootPath, None), entry(Fact::Shells, None)],
                clock(usize::MAX, Duration::ZERO),
            );
            let parsed = batch::parse_output(out.as_bytes()).unwrap();
            assert_eq!(parsed[0].status, EntryStatus::Cannot);
            assert_eq!(
                parsed[0].bytes,
                b"seawall-helper: cannot read root_path: a folder of PATH cannot be read"
            );
            assert_eq!(parsed[1].status, EntryStatus::Ok);
            assert!(parsed[1].bytes.starts_with(b"/bin/sh\n"));
        }
    }

    #[test]
    fn root_path_names_and_bad_lines() {
        let machine = || {
            Fake::new()
                .file(
                    PASSWD,
                    "toor:x:0:0::/:/s\nroot:x:0:0::/:/s\nann:x:7:7::/:/s\n",
                )
                .file(GROUP, "staff:x:50:\n")
                .file(LOGIN_DEFS, "ENV_SUPATH PATH=/a\n")
                .file(ENVIRONMENT, "PATH=/a:/b::rel:/gone\n")
                .directory("/", 0o755, 0, 0)
                .directory("/a", 0o755, 0, 0)
                .directory("/b", 0o2775, 7, 50)
        };
        assert_eq!(
            machine().read(Fact::RootPath, None).unwrap(),
            "/a directory 0755 root root\n/b directory 2775 ann staff\n. relative - - -\n\
             rel relative - - -\n/gone absent 0755 root root"
        );
        let unnamed = machine().directory("/a", 0o755, 1234, 4321);
        assert!(
            unnamed
                .read(Fact::RootPath, None)
                .unwrap()
                .starts_with("/a directory 0755 1234 4321\n")
        );
        // A bad line of a name file ends the fact before the first stat.
        for environment in ["PATH=/a\n", ""] {
            for (path, reason) in [
                (PASSWD, "a line of /etc/passwd has an unexpected form"),
                (GROUP, "a line of /etc/group has an unexpected form"),
            ] {
                let fake = machine()
                    .file(ENVIRONMENT, environment)
                    .file(path, "+nis\n");
                assert_eq!(fake.read(Fact::RootPath, None).unwrap_err(), reason);
                assert!(fake.stated.borrow().is_empty());
            }
        }
    }

    #[test]
    fn a_folder_that_does_not_exist_shows_its_nearest_parent() {
        let machine = |path: &str| {
            Fake::new()
                .file(PASSWD, "root:x:0:0::/:/s\nann:x:7:7::/:/s\n")
                .file(GROUP, "root:x:0:\nstaff:x:50:\n")
                .file(LOGIN_DEFS, &format!("ENV_SUPATH {path}\n"))
                .directory("/", 0o755, 0, 0)
                .directory("/open", 0o1777, 0, 0)
                .directory("/opt", 0o755, 0, 0)
                .directory("/opt/ann", 0o755, 7, 50)
        };
        let read = |fake: Fake| fake.read(Fact::RootPath, None);
        let error = Err("a folder of PATH cannot be read".to_string());
        for (path, parent) in [
            ("/gone", "0755 root root"),
            ("/open/bin", "1777 root root"),
            ("/open/tools/bin/", "1777 root root"),
            ("/opt/ann/a/b/c", "0755 ann staff"),
            ("/opt/gone/bin", "0755 root root"),
        ] {
            assert_eq!(read(machine(path)), Ok(format!("{path} absent {parent}")));
        }
        // A link to nothing: the folder that it names is the one that a user can make.
        for (path, link, target, parent) in [
            ("/opt/x", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x/", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x/bin", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x", "/opt/x", "ann/x", "0755 ann staff"),
            ("/open/x", "/open/x", "/opt/gone", "0755 root root"),
        ] {
            let fake = machine(path).link(link, Ok(target));
            assert_eq!(
                read(fake),
                Ok(format!("{path} absent {parent}")),
                "{path} {target}"
            );
        }
        // A chain of 40 links is followed, and one more is refused, as a loop is.
        let chain = |count: usize| {
            (0..count).fold(machine("/opt/0"), |fake, n| {
                let target = if n + 1 == count {
                    "/open/x".to_string()
                } else {
                    format!("/opt/{}", n + 1)
                };
                fake.link(&format!("/opt/{n}"), Ok(&target))
            })
        };
        assert_eq!(
            read(chain(MAX_LINKS)),
            Ok("/opt/0 absent 1777 root root".to_string())
        );
        assert_eq!(read(chain(MAX_LINKS + 1)), error);
        // A link or a parent that cannot be read, and no root folder.
        let denied = io::ErrorKind::PermissionDenied;
        assert_eq!(read(machine("/opt/x").link("/opt/x", Err(denied))), error);
        assert_eq!(read(machine("/opt/x").stat_error("/opt", denied)), error);
        let mut empty = machine("/x");
        empty.stats.clear();
        assert_eq!(read(empty), error);
    }

    #[test]
    fn shell_settings_reads_the_login_files() {
        let machine = || {
            Fake::new()
                .file(PROFILE, "for i in /etc/profile.d/*.sh; do . $i; done\n")
                .file("/etc/profile.d/a.sh", "umask 027\nreadonly TMOUT=600\n")
                .file(ROOT_BASHRC, "umask 077\n")
                .file("/root/.profile", ". ~/.bashrc\n")
        };
        let with_file = machine().glob_to(PROFILE_D, &["/etc/profile.d/a.sh"]);
        let value = with_file.read(Fact::ShellSettings, None).unwrap();
        assert_eq!(
            value,
            "umask_system 027 -\numask_root 077 -\ntmout 600 readonly"
        );
        // With no match, the expansion is the pattern, which is no file.
        let value = machine().read(Fact::ShellSettings, None).unwrap();
        assert_eq!(
            value,
            "umask_system unset -\numask_root 077 -\ntmout unset not-readonly"
        );
        // A link to nothing in the folder counts as no file, and an unreadable file is an error.
        let paths = ["/etc/profile.d/a.sh", "/etc/profile.d/b.sh"];
        let dangling = machine().glob_to(PROFILE_D, &paths);
        assert!(dangling.read(Fact::ShellSettings, None).is_ok());
        let closed = machine().glob_to(PROFILE_D, &paths);
        for fake in [
            closed.denied(paths[1]),
            machine().glob_to(PROFILE_D, &paths).null(paths[1]),
        ] {
            assert_eq!(
                fake.read(Fact::ShellSettings, None).unwrap_err(),
                "a file of /etc/profile.d cannot be read"
            );
        }
        // Only the first of root's profiles counts, also when it sources nothing.
        let first = machine().file("/root/.bash_login", "umask 007\n");
        let value = first.read(Fact::ShellSettings, None).unwrap();
        assert!(value.contains("\numask_root 007 -\n"), "{value}");
        let first = first.file("/root/.bash_profile", "");
        let value = first.read(Fact::ShellSettings, None).unwrap();
        assert!(value.contains("\numask_root unset -\n"), "{value}");
        let closed = machine().denied("/root/.bash_profile");
        assert_eq!(
            closed.read(Fact::ShellSettings, None).unwrap_err(),
            "/root/.bash_profile cannot be read"
        );
    }
}
