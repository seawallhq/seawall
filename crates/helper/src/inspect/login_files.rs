//! The reads of `root_path`, `shell_settings` and `shells`: the files that a login reads. No
//! program runs.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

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

/// The most links that [`deciding_folder`] follows, as many as the kernel does for one path.
const MAX_LINKS: usize = 40;

/// The metadata of the folder that decides who can change what root runs from `path`. The walk goes
/// from `/` to `path` and through each link to the place that it names, so it also passes the folder
/// that holds the link. The first folder that another user owns or can write to decides, because
/// that user can replace what comes after it. Without one, it is `path` itself, or the nearest folder
/// above it when that is missing or is no folder. `None` when there is no such folder, or too many
/// links.
fn deciding_folder(host: &dyn Host, path: &str) -> Result<Option<FileMeta>, FsError> {
    // The parts of a path, the first one at the end.
    let parts = |path: &Path| -> Vec<OsString> {
        let part = |part: Component| match part {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        };
        path.components().rev().filter_map(part).collect()
    };
    let mut left = parts(Path::new(path));
    let mut at = PathBuf::from("/");
    let mut folder = None;
    let mut links = 0;
    loop {
        match stat(host, &at)? {
            Some(meta) if meta.kind == "directory" => {
                folder = Some(meta);
                if meta.uid != 0 || meta.mode & 0o022 != 0 {
                    return Ok(folder);
                }
            }
            _ => return Ok(folder),
        }
        let Some(part) = left.pop() else {
            return Ok(folder);
        };
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(part);
        match host.read_link(&next)? {
            None => at = next,
            Some(_) if links == MAX_LINKS => return Ok(None),
            Some(target) => {
                links += 1;
                if target.is_absolute() {
                    at = PathBuf::from("/");
                }
                left.extend(parts(&target));
            }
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
        |path| {
            let meta = stat(host, path).map_err(|_| unreadable())?;
            let folder = deciding_folder(host, path).ok().flatten();
            Ok((
                meta.map_or("absent", |meta| meta.kind),
                folder.ok_or_else(unreadable)?,
            ))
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
    use rustix::fs::FileType;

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
        // A file in the way: a user who can write to its folder can replace it.
        let with_file = |path: &str| {
            let mut fake = machine(path).directory("/opt/ann/tool", 0o755, 0, 0);
            let tool = fake.stats.get_mut(Path::new("/opt/ann/tool")).unwrap();
            tool.as_mut().unwrap().kind = FileType::RegularFile;
            fake
        };
        for path in ["/opt/ann/tool/bin", "/opt/ann/tool/a/bin"] {
            assert_eq!(
                read(with_file(path)),
                Ok(format!("{path} absent 0755 ann staff"))
            );
        }
        let mut linked = with_file("/opt/l/bin").link("/opt/l", Ok("/opt/ann/tool"));
        let tool = linked.stats[Path::new("/opt/ann/tool")];
        linked.stats.insert(PathBuf::from("/opt/l"), tool);
        assert_eq!(
            read(linked),
            Ok("/opt/l/bin absent 0755 ann staff".to_string())
        );
        // A link to nothing: the folder that it names is the one that a user can make.
        for (path, link, target, parent) in [
            ("/opt/x", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x/", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x/bin", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x", "/opt/x", "ann/x", "0755 ann staff"),
            // Another user can replace the link.
            ("/open/x", "/open/x", "/opt/gone", "1777 root root"),
            (
                "/opt/ann/x/bin",
                "/opt/ann/x",
                "/opt/gone",
                "0755 ann staff",
            ),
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
    fn an_entry_of_path_that_is_a_file_or_a_link() {
        let meta = |kind: FileType| {
            Ok(crate::fsops::Meta {
                kind,
                mode: 0o755,
                uid: 0,
                gid: 0,
            })
        };
        let (file, folder) = (FileType::RegularFile, FileType::Directory);
        // The entry, its type after links, and the links with their targets.
        type Links = &'static [(&'static str, &'static str)];
        let cases: [(&str, FileType, Links, &str); 18] = [
            ("/opt/tool", file, &[], "file 0755 root root"),
            ("/opt/ann/tool", file, &[], "file 0755 ann staff"),
            ("/open/tool", file, &[], "file 1777 root root"),
            ("/opt/ann/tool", FileType::Fifo, &[], "fifo 0755 ann staff"),
            // A link in a folder of root counts for the place that it names.
            (
                "/opt/l",
                folder,
                &[("/opt/l", "/usr/bin")],
                "directory 0755 root root",
            ),
            (
                "/opt/l",
                folder,
                &[("/opt/l", "ann")],
                "directory 0755 ann staff",
            ),
            (
                "/opt/l",
                file,
                &[("/opt/l", "ann/tool")],
                "file 0755 ann staff",
            ),
            (
                "/opt/l",
                file,
                &[("/opt/l", "/usr/bin/tool")],
                "file 0755 root root",
            ),
            // The user of the folder of a link can replace the link.
            (
                "/opt/ann/l",
                folder,
                &[("/opt/ann/l", "/usr/bin")],
                "directory 0755 ann staff",
            ),
            (
                "/opt/ann/l",
                file,
                &[("/opt/ann/l", "/usr/bin/tool")],
                "file 0755 ann staff",
            ),
            (
                "/opt/l",
                folder,
                &[("/opt/l", "/opt/ann/l"), ("/opt/ann/l", "/usr/bin")],
                "directory 0755 ann staff",
            ),
            // Every folder on the way counts, and the first one that another user can change.
            ("/opt/ann/bin", folder, &[], "directory 0755 ann staff"),
            ("/opt/ann/a/bin", folder, &[], "directory 0755 ann staff"),
            ("/open/ann/bin", folder, &[], "directory 1777 root root"),
            ("/team/bin", folder, &[], "directory 0775 root staff"),
            (
                "/opt/l/bin",
                folder,
                &[("/opt/l", "../opt/./ann")],
                "directory 0755 ann staff",
            ),
            (
                "/opt/ann/l/bin",
                folder,
                &[("/opt/ann/l", "/usr")],
                "directory 0755 ann staff",
            ),
            (
                "/opt/l/bin",
                folder,
                &[("/opt/l", "/opt/m"), ("/opt/m", "../usr")],
                "directory 0755 root root",
            ),
        ];
        for (path, kind, links, want) in cases {
            let mut fake = Fake::new()
                .file(PASSWD, "root:x:0:0::/:/s\nann:x:7:7::/:/s\n")
                .file(GROUP, "root:x:0:\nstaff:x:50:\n")
                .file(LOGIN_DEFS, &format!("ENV_SUPATH {path}\n"))
                .directory("/", 0o755, 0, 0)
                .directory("/open", 0o1777, 0, 0)
                .directory("/opt", 0o755, 0, 0)
                .directory("/opt/ann", 0o755, 7, 50)
                .directory("/opt/ann/a", 0o755, 0, 0)
                .directory("/opt/ann/bin", 0o755, 0, 0)
                .directory("/open/ann", 0o755, 7, 50)
                .directory("/team", 0o775, 0, 50)
                .directory("/usr", 0o755, 0, 0)
                .directory("/usr/bin", 0o755, 0, 0);
            fake.stats.insert(PathBuf::from(path), meta(kind));
            for (link, target) in links {
                fake = fake.link(link, Ok(target));
            }
            assert_eq!(
                fake.read(Fact::RootPath, None),
                Ok(format!("{path} {want}")),
                "{path} {links:?}"
            );
        }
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
