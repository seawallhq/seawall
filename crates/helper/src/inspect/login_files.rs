//! The reads of `root_path`, `shell_settings` and `shells`: the files that a login reads. No
//! program runs.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use protocol::CANNOT_TELL;
use protocol::names::SYSTEM_BASHRC;
use protocol::parse::login_shell::{self, COMPLETION_FOLDERS, Stop};
use protocol::parse::{FileMeta, passwd_shadow, shell_settings};

use super::accounts::{groups, passwd};
use super::{Cannot, Host, LOGIN_DEFS, optional, stat};
use crate::fsops::{FsError, Kind};

/// The login shells.
pub(super) const SHELLS: &str = "/etc/shells";

/// The `PATH` that `pam_env` sets.
pub(super) const ENVIRONMENT: &str = "/etc/environment";

/// The files that `/etc/profile` sources in its loop.
pub(super) const PROFILE_D: &str = "/etc/profile.d/*.sh";

/// The most links that [`deciding_folder`] follows, as many as the kernel does for one path.
const MAX_LINKS: usize = 40;

/// The error number `ELOOP` of Linux on both targets: a path goes through too many links.
const ELOOP: i32 = 40;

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

/// The login files of the host. The reader asks only for a file that a command of the login reads,
/// so any other file may be unreadable.
struct Login<'a>(&'a dyn Host);

impl login_shell::LoginFiles for Login<'_> {
    type Error = Cannot;

    fn system_bashrc(&self) -> Option<&'static str> {
        SYSTEM_BASHRC.get(self.0.family())
    }

    fn read(&mut self, path: &str, only_regular: bool) -> Result<Option<String>, Cannot> {
        let file = Path::new(path);
        match self.0.read_config(file) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.is_missing() => Ok(None),
            Err(FsError::NotRegular | FsError::NullDevice) if only_regular => Ok(None),
            Err(FsError::NullDevice) => Ok(Some(String::new())),
            Err(FsError::NotRegular) if matches!(self.0.kind(file), Ok(Some(Kind::Folder))) => {
                Ok(Some(String::new()))
            }
            // The test with `-f` is false for a link that loops.
            Err(FsError::Io(e)) if only_regular && e.raw_os_error() == Some(ELOOP) => Ok(None),
            // A socket cannot be opened, so its read fails in another way.
            Err(_) if only_regular && matches!(self.0.kind(file), Ok(Some(Kind::Other))) => {
                Ok(None)
            }
            Err(_) => {
                // The name of a file in one of these folders is not printed.
                let folder = file.parent().and_then(Path::to_str).filter(|folder| {
                    *folder == "/etc/profile.d" || COMPLETION_FOLDERS.contains(folder)
                });
                Err(Cannot(match folder {
                    Some(folder) => format!("a file of {folder} cannot be read"),
                    None => format!("{path} cannot be read"),
                }))
            }
        }
    }

    fn profile_d(&mut self) -> Result<Vec<String>, Cannot> {
        // With no match, the expansion gives the pattern itself, which is a missing file.
        let missing = |path: &Path| {
            let read = || self.0.read_config(path);
            path == Path::new(PROFILE_D) && read().is_err_and(|e| e.is_missing())
        };
        let unreadable = |_| Cannot::new("/etc/profile.d cannot be read");
        let mut paths = self.0.glob(PROFILE_D).map_err(unreadable)?;
        paths.retain(|path| !missing(path));
        let name = |path: &PathBuf| {
            let name = path.file_name().unwrap_or_default();
            name.to_string_lossy().into_owned()
        };
        Ok(paths.iter().map(name).collect())
    }

    fn completion_files(&mut self, folder: &str) -> Result<Vec<String>, Cannot> {
        match self.0.list_config(Path::new(folder)) {
            Err(e) if e.is_missing() => Ok(Vec::new()),
            names => names.map_err(|_| Cannot(format!("{folder} cannot be read"))),
        }
    }
}

pub(super) fn shell_settings(host: &dyn Host) -> Result<String, Cannot> {
    login_shell::shell_settings(&mut Login(host)).map_err(|stop| match stop {
        Stop::Read(cannot) => cannot,
        Stop::CannotTell(place) => Cannot(format!("{CANNOT_TELL}{place}")),
    })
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
    use crate::family::OS_RELEASE;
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
        ]);
        for path in [
            PROFILE,
            BASH_BASHRC,
            ROOT_BASHRC,
            "/root/.profile",
            // A file that the reader only looks for.
            "/etc/byobu/autolaunch",
        ] {
            let fake = clean_machine("ubuntu-24.04").denied(path);
            assert_eq!(
                fake.read(Fact::ShellSettings, None).unwrap_err(),
                format!("{path} cannot be read")
            );
        }
        // An empty one is enough for byobu to start.
        let fake = clean_machine("ubuntu-24.04").file("/etc/byobu/autolaunch", "");
        let reason = fake.read(Fact::ShellSettings, None).unwrap_err();
        assert!(reason.starts_with("cannot tell: "), "{reason}");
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

    const LOOP: &str = "if [ -d /etc/profile.d ]; then
  for i in /etc/profile.d/*.sh; do
    if [ -r $i ]; then
      . $i
    fi
  done
  unset i
fi
";

    const COMPLETION: &str = "if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi
";

    #[test]
    fn shell_settings_reads_the_login_files() {
        let machine = || {
            Fake::new()
                .file(PROFILE, LOOP)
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
            machine().glob_to(PROFILE_D, &paths).pipe(paths[1]),
        ] {
            assert_eq!(
                fake.read(Fact::ShellSettings, None).unwrap_err(),
                "a file of /etc/profile.d cannot be read"
            );
        }
        // bash goes on after a folder and after the null device there.
        for fake in [
            machine().glob_to(PROFILE_D, &paths).folder(paths[1], &[]),
            machine().glob_to(PROFILE_D, &paths).null(paths[1]),
        ] {
            assert_eq!(
                fake.read(Fact::ShellSettings, None).unwrap(),
                "umask_system 027 -\numask_root 077 -\ntmout 600 readonly"
            );
        }
        // bash reads the null device as an empty file, and goes on after a folder. A test with `-f`
        // skips a named pipe, a socket and a link that loops, and without it the login waits for the
        // pipe. A path whose kind cannot be read is not guessed.
        let aliases = "/root/.bash_aliases";
        for (source, skips) in [
            (". ~/.bash_aliases", false),
            ("[ -r ~/.bash_aliases ] && . ~/.bash_aliases", false),
            ("[ -f ~/.bash_aliases ] && . ~/.bash_aliases", true),
            (
                "if [ -f ~/.bash_aliases ]; then\n. ~/.bash_aliases\nfi",
                true,
            ),
        ] {
            let sources = || machine().file(ROOT_BASHRC, &format!("{source}\numask 077\n"));
            for (fake, reads) in [
                (sources().null(aliases), true),
                (sources().folder(aliases, &[]), true),
                (sources().pipe(aliases), skips),
                (sources().socket(aliases), skips),
                (sources().looping(aliases), skips),
                (sources().folder(aliases, &[]).no_kind(aliases), skips),
                (sources().socket(aliases).no_kind(aliases), false),
                (sources().denied(aliases), false),
            ] {
                let want = if reads {
                    Ok("umask_system unset -\numask_root 077 -\ntmout unset not-readonly")
                } else {
                    Err("/root/.bash_aliases cannot be read")
                };
                let read = fake.read(Fact::ShellSettings, None);
                assert_eq!(read.as_deref().map_err(String::as_str), want, "{source}");
            }
        }
        // Such a first profile counts, so bash does not read the next one.
        let first = "/root/.bash_profile";
        for fake in [machine().null(first), machine().folder(first, &[])] {
            let value = fake.read(Fact::ShellSettings, None).unwrap();
            assert!(value.contains("\numask_root unset -\n"), "{value}");
        }
        // Only the first of root's profiles counts, also when it sources nothing.
        let first = machine().file("/root/.bash_login", "umask 007\n");
        let value = first.read(Fact::ShellSettings, None).unwrap();
        assert!(value.contains("\numask_root 007 -\n"), "{value}");
        let first = first.file("/root/.bash_profile", "");
        let value = first.read(Fact::ShellSettings, None).unwrap();
        assert!(value.contains("\numask_root unset -\n"), "{value}");
        // Another first profile can source `.profile`, which is then read too, and only then.
        for first in ["/root/.bash_login", "/root/.bash_profile"] {
            let sources = machine()
                .file(ROOT_BASHRC, "")
                .file("/root/.profile", "umask 022\n")
                .file(first, "umask 027\n. ~/.profile\n");
            let value = sources.read(Fact::ShellSettings, None).unwrap();
            assert!(value.contains("\numask_root 022 -\n"), "{value}");
            assert_eq!(
                machine()
                    .file(first, ". ~/.profile\n")
                    .denied("/root/.profile")
                    .read(Fact::ShellSettings, None)
                    .unwrap_err(),
                "/root/.profile cannot be read"
            );
            // A login does not read it when no command sources it: a link to the null device, a
            // folder, or a file that cannot be read.
            for fake in [
                machine().null("/root/.profile"),
                machine().folder("/root/.profile", &[]),
                machine().denied("/root/.profile"),
            ] {
                let value = fake
                    .file(first, "umask 027\n")
                    .read(Fact::ShellSettings, None)
                    .unwrap();
                assert!(value.contains("\numask_root 027 -\n"), "{value}");
            }
        }
        // The same holds for `.bashrc` and for a file of /etc/profile.d.
        for (path, reason) in [
            (ROOT_BASHRC, "/root/.bashrc cannot be read"),
            (
                "/etc/profile.d/a.sh",
                "a file of /etc/profile.d cannot be read",
            ),
        ] {
            for (profile, want) in [
                ("umask 027\n", Ok(())),
                (". ~/.bashrc; . /etc/profile.d/a.sh\n", Err(reason)),
                // The reader stops before it asks for the file.
                (
                    "umask 027\n. $X\n. ~/.bashrc\n",
                    Err("cannot tell: /root/.bash_profile line 2"),
                ),
            ] {
                let read = machine()
                    .file(PROFILE, "")
                    .file("/root/.bash_profile", profile)
                    .glob_to(PROFILE_D, &["/etc/profile.d/a.sh"])
                    .denied(path)
                    .read(Fact::ShellSettings, None);
                match want {
                    Ok(()) => assert!(read.unwrap().contains("umask_root 027"), "{profile}"),
                    Err(reason) => assert_eq!(read.unwrap_err(), reason, "{profile}"),
                }
            }
        }
        // The name of a file is text of the server: one that is not plain is not printed.
        let name = "/etc/profile.d/a\u{1b}[2J.sh";
        assert_eq!(
            machine()
                .file(name, "x\n")
                .glob_to(PROFILE_D, &[name])
                .read(Fact::ShellSettings, None)
                .unwrap_err(),
            "cannot tell: /etc/profile line 2"
        );
        // The files of bash-completion: the first unknown one by its name, those that are no regular
        // file, and a folder or a file that cannot be read.
        let folder = "/etc/bash_completion.d";
        let completion = |names: &[&str]| {
            Fake::new()
                .file(PROFILE, COMPLETION)
                .file("/usr/share/bash-completion/bash_completion", "x\n")
                .file("/etc/bash_completion.d/a", "umask 022\n")
                .file("/etc/bash_completion.d/b", "umask 022\n")
                .pipe("/etc/bash_completion.d/pipe")
                .folder("/etc/bash_completion.d/old files", &[])
                .folder(folder, names)
        };
        let system = |os_release: &str| Fake::new().file(OS_RELEASE, os_release);
        for (fake, want) in [
            // The shipped profile of Debian sources a file whose name is not known when the family is not.
            (
                system("VERSION_ID=9.9\n")
                    .file(PROFILE, &fixture("shell_settings", "debian-13.profile")),
                Err("cannot tell: /etc/profile line 16"),
            ),
            // The Red Hat family has another name for it.
            (
                system("ID=rocky\n")
                    .file(PROFILE, ". /etc/bashrc\n")
                    .file("/etc/bashrc", "umask 027\n"),
                Ok("umask_system 027 -\numask_root 027 -\ntmout unset not-readonly"),
            ),
            (
                completion(&["b", "a"]),
                Err("cannot tell: /etc/bash_completion.d/a line 1"),
            ),
            (
                completion(&["pipe", "gone"]),
                Ok("umask_system unset -\numask_root unset -\ntmout unset not-readonly"),
            ),
            (
                completion(&["loop"]).looping("/etc/bash_completion.d/loop"),
                Ok("umask_system unset -\numask_root unset -\ntmout unset not-readonly"),
            ),
            // The name and the count matter only for a regular file.
            (
                completion(&["old files"]),
                Ok("umask_system unset -\numask_root unset -\ntmout unset not-readonly"),
            ),
            (
                completion(&["pipe"; 300]),
                Ok("umask_system unset -\numask_root unset -\ntmout unset not-readonly"),
            ),
            // A name that was no UTF-8 names no file, so its read cannot tell what is there.
            (
                completion(&["a\u{fffd}"]),
                Err("cannot tell: /etc/profile line 3"),
            ),
            (
                completion(&[]).denied(folder),
                Err("/etc/bash_completion.d cannot be read"),
            ),
            (
                completion(&["a"]).denied("/etc/bash_completion.d/a"),
                Err("a file of /etc/bash_completion.d cannot be read"),
            ),
        ] {
            let read = fake.read(Fact::ShellSettings, None);
            assert_eq!(read.as_deref().map_err(String::as_str), want);
        }
        let only = machine();
        only.read(Fact::ShellSettings, None).unwrap();
        let reads = only.read.borrow();
        let profiles = reads.iter().filter(|p| p.ends_with(".profile")).count();
        assert_eq!(profiles, 1);
        let closed = machine().denied("/root/.bash_profile");
        assert_eq!(
            closed.read(Fact::ShellSettings, None).unwrap_err(),
            "/root/.bash_profile cannot be read"
        );
    }
}
