//! The reads of `config_value`, `pam_stack` and `limits`: which files each one opens, in which
//! order, and what a missing file means. The parsers of `protocol::parse` get the texts.
//!
//! A missing file has a meaning of its own for each program. Any other error, and a path that is
//! not a regular file, ends the read, so a file that cannot be read never looks like one that sets
//! nothing.

use std::io;
use std::path::{Path, PathBuf};

use protocol::parse::ParseError;
use protocol::parse::config::{self, Include, MAX_INCLUDE_DEPTH, Texts};
use protocol::parse::limits;
use protocol::parse::pam::{self, Lookup};
use protocol::tables::{ConfigFile, ConfigParser, config_file, has_pam_service, is_audit_plugin};

use crate::fsops::{self, FsError, Kind, Loops};
use crate::inspect::{Cannot, Host, no_known_name, package_version};

/// The folders of the PAM files, in the order in which `libpam` looks.
const PAM_FOLDERS: [&str; 2] = ["/etc/pam.d", "/usr/lib/pam.d"];

const FILE: ParseError = ParseError("a configuration file cannot be read");
const FOLDER: ParseError = ParseError("a configuration folder cannot be read");
const MISSING: ParseError = ParseError("an included file is missing");
const PATTERN: ParseError = ParseError("an include has a path that the helper does not read");

type Read<T> = Result<T, ParseError>;

/// The value of a listed key, or `unset`.
pub(crate) fn config_value(host: &dyn Host, id: &str, key: &str) -> Result<String, Cannot> {
    let file = table_entry(id)?;
    let mut texts = texts(host, file)?;
    if file.parser == ConfigParser::Aide && texts.main.is_some() {
        // With no answer, the version is unknown, and the parser takes the more careful way.
        texts.aide_version = package_version(host, "aide").ok();
    }
    Ok(config::value(file, key, &texts, &mut |include| {
        included(host, include)
    })?)
}

/// The hard limit of an item for every user.
pub(crate) fn hard_limit(host: &dyn Host, item: &str) -> Result<String, Cannot> {
    let texts = texts(host, table_entry("limits")?)?;
    let texts: Vec<String> = texts.main.into_iter().chain(texts.drop_ins).collect();
    Ok(limits::hard_limit(item, &texts)?)
}

/// The database that `dailyaidecheck` needs, when its configuration names one.
pub(crate) fn aide_database(host: &dyn Host) -> Read<Option<PathBuf>> {
    let defaults = read(host, Path::new("/etc/default/aide"))?.unwrap_or_default();
    let packaged = table_entry("aide")?.main.get(host.family());
    let packaged = packaged.and_then(|main| main.first().copied());
    let Some(main) = config::checked_config(&defaults)?.or(packaged) else {
        return Ok(None);
    };
    let text = read(host, Path::new(main))?.unwrap_or_default();
    Ok(config::checked_database(&text).map(PathBuf::from))
}

/// The expanded stack of a service.
pub(crate) fn pam_stack(host: &dyn Host, service: &str) -> Result<String, Cannot> {
    if !has_pam_service(service, host.family()) {
        return Err(no_known_name(service));
    }
    Ok(pam::stack(service, |name, lookup| {
        let folders = match lookup {
            Lookup::Service => &PAM_FOLDERS[..],
            Lookup::AtInclude => &PAM_FOLDERS[..1],
        };
        for folder in folders {
            let text = read(host, &Path::new(folder).join(name))
                .map_err(|_| ParseError("a PAM file cannot be read"))?;
            if text.is_some() {
                return Ok(text);
            }
        }
        Ok(None)
    })?)
}

/// The entry of `config_files`. The argument check has seen the id, so this does not fail.
fn table_entry(id: &str) -> Read<&'static ConfigFile> {
    config_file(id).ok_or(ParseError("the file id is not valid"))
}

/// The main file, the first that exists, and the drop-ins. For systemd, a link to `/dev/null` is an
/// empty file that still hides the files after it.
fn texts(host: &dyn Host, file: &ConfigFile) -> Result<Texts, Cannot> {
    let mains = file.main.get(host.family());
    let mains = mains.ok_or_else(|| no_known_name(file.id))?;
    let masks = matches!(file.parser, ConfigParser::Systemd { .. });
    let text = |path: &Path| {
        if masks && host.kind(path).map_err(|_| FILE)? == Some(Kind::Null) {
            return Ok(Some(String::new()));
        }
        read(host, path)
    };
    let mut found = Texts::default();
    for path in mains {
        found.main = text(Path::new(path))?;
        if found.main.is_some() {
            break;
        }
    }
    let mut folders = Vec::new();
    for folder in file.drop_ins {
        folders.push((*folder, names(host, folder)?.unwrap_or_default()));
    }
    for path in config::drop_ins(file, &folders) {
        found.drop_ins.push(text(Path::new(&path))?.ok_or(FILE)?);
    }
    Ok(found)
}

/// The text of a file, or `None` when it does not exist.
fn read(host: &dyn Host, path: &Path) -> Read<Option<String>> {
    match host.read_config(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if is_missing(&e) => Ok(None),
        Err(_) => Err(FILE),
    }
}

/// The names in a folder, or `None` when it does not exist.
fn names(host: &dyn Host, folder: &str) -> Read<Option<Vec<String>>> {
    match host.list_config(Path::new(folder)) {
        Ok(names) => Ok(Some(names)),
        Err(e) if is_missing(&e) => Ok(None),
        Err(_) => Err(FOLDER),
    }
}

fn is_missing(error: &FsError) -> bool {
    matches!(error, FsError::Io(e) if e.kind() == io::ErrorKind::NotFound)
}

/// The text of a file that a listing or a pattern gave. One that is gone since then is an error.
fn read_listed(host: &dyn Host, path: &Path) -> Read<String> {
    read(host, path)?.ok_or(FILE)
}

/// The texts of the files that an include line names, in reading order.
fn included(host: &dyn Host, include: &Include) -> Read<Vec<String>> {
    match include {
        Include::Rsyslog { path, optional } => {
            let mut texts = Vec::new();
            rsyslog(host, path, *optional, 0, &mut texts)?;
            Ok(texts)
        }
        Include::SshClient(path) => match find(host, path, Loops::Skip)? {
            Found::Files(paths) => paths.iter().map(|p| read_listed(host, p)).collect(),
            Found::NoFolder | Found::NoFile => Ok(Vec::new()),
        },
        // chrony 4.2 stops at such a link, and the later releases skip it.
        Include::Chrony(path) => match find(host, path, Loops::Error)? {
            Found::Files(paths) => paths.iter().map(|p| read_listed(host, p)).collect(),
            Found::NoFolder | Found::NoFile => Err(MISSING),
        },
        Include::ChronyFolders { folders, suffix } => {
            let mut listed = Vec::new();
            for folder in folders {
                absolute(folder)?;
                listed.push((folder.as_str(), names(host, folder)?.unwrap_or_default()));
            }
            config::by_name(&listed, suffix)
                .iter()
                .map(|path| read_listed(host, Path::new(path)))
                .collect()
        }
        Include::Aide {
            path,
            expression: None,
            runs,
        } => {
            absolute(path)?;
            let file = Path::new(path);
            if *runs && is_program(host, file)? {
                return Ok(Vec::new());
            }
            Ok(vec![read(host, file)?.ok_or(MISSING)?])
        }
        Include::Aide {
            path,
            expression: Some(expression),
            runs,
        } => {
            absolute(path)?;
            let mut names = names(host, path)?.ok_or(MISSING)?;
            names.sort_unstable();
            let mut texts = Vec::new();
            for name in names {
                let file = Path::new(path).join(&name);
                // aide skips a folder and a device, and stops at a link to nothing.
                let kind = host.kind(&file).map_err(|_| FILE)?.ok_or(FILE)?;
                let matches = config::name_matches(expression, &name).ok_or(PATTERN)?;
                if kind == Kind::File && matches && !(*runs && is_program(host, &file)?) {
                    texts.push(read_listed(host, &file)?);
                }
            }
            Ok(texts)
        }
        Include::AuditdPlugins(folder) => {
            absolute(folder)?;
            let mut texts = Vec::new();
            for name in names(host, folder)?.unwrap_or_default() {
                let file = Path::new(folder).join(&name);
                if is_audit_plugin(&name) && host.kind(&file).map_err(|_| FILE)? == Some(Kind::File)
                {
                    texts.push(read_listed(host, &file)?);
                }
            }
            Ok(texts)
        }
    }
}

/// Whether aide runs the file of an `@@x_include` instead of reading it: a regular file that its
/// owner can execute. The helper runs nothing, so the lines of its output are not seen.
fn is_program(host: &dyn Host, file: &Path) -> Read<bool> {
    let is_file = host.kind(file).map_err(|_| FILE)? == Some(Kind::File);
    Ok(is_file && host.is_executable(file).map_err(|_| FILE)?)
}

/// An include of rsyslog. For a folder, rsyslog puts a `*` after the path as it is written, so
/// `/etc/rsyslog.d` also reaches `/etc/rsyslog.d.old`. A folder that a pattern finds stands for the
/// files in it.
fn rsyslog(
    host: &dyn Host,
    path: &str,
    optional: bool,
    depth: usize,
    texts: &mut Vec<String>,
) -> Read<()> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ParseError("the included folders are nested too deeply"));
    }
    absolute(path)?;
    let folder = host.kind(Path::new(path)).map_err(|_| FILE)? == Some(Kind::Folder);
    let pattern = if folder {
        format!("{path}*")
    } else {
        path.to_string()
    };
    let paths = match find(host, &pattern, Loops::Skip)? {
        Found::Files(paths) => paths,
        Found::NoFolder => return Ok(()),
        Found::NoFile if optional => return Ok(()),
        Found::NoFile => return Err(MISSING),
    };
    for path in paths {
        match host.kind(&path).map_err(|_| FILE)? {
            Some(Kind::Folder) => {
                let folder = path.to_str().ok_or(PATTERN)?;
                rsyslog(host, &format!("{folder}/"), optional, depth + 1, texts)?;
            }
            _ => texts.push(read_listed(host, &path)?),
        }
    }
    Ok(())
}

/// What a path or a pattern of an include names.
enum Found {
    /// The files, in order. None for a pattern that matches nothing in a folder that exists.
    Files(Vec<PathBuf>),
    /// The folder in front of the pattern does not exist.
    NoFolder,
    /// The path has no metacharacter and does not exist.
    NoFile,
}

/// Refuses a relative path: it would start at the folder that the program runs in.
fn absolute(path: &str) -> Read<()> {
    if path.starts_with('/') {
        Ok(())
    } else {
        Err(PATTERN)
    }
}

/// The files that a path or a pattern names. The folder in front of a pattern is opened first,
/// because [`Host::glob_existing`] does not tell a folder that does not exist from an empty one.
/// Any folder on the way that cannot be read is an error. `loops` says whether a path that goes on
/// through a link to itself is one too, when a wildcard found the link. A link to itself that is the
/// last name is a match, and then a file that cannot be read.
fn find(host: &dyn Host, path: &str, loops: Loops) -> Read<Found> {
    absolute(path)?;
    // The programs read the first forms in more than one way, and a class depends on the locale of each.
    if !fsops::one_reading(path) || path.contains("[:") {
        return Err(PATTERN);
    }
    let Some(meta) = path.find(['*', '?', '[']) else {
        return Ok(match host.kind(Path::new(path)).map_err(|_| FILE)? {
            Some(_) => Found::Files(vec![PathBuf::from(path)]),
            None => Found::NoFile,
        });
    };
    let folder = &path[..=path[..meta].rfind('/').unwrap_or(0)];
    if names(host, folder)?.is_none() {
        return Ok(Found::NoFolder);
    }
    let paths = host.glob_existing(path, loops).map_err(|_| FOLDER)?;
    Ok(Found::Files(paths))
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use protocol::facts::Fact;
    use protocol::parse::config::Include;
    use protocol::tables::{CONFIG_KEYS, PAM_SERVICES, config_file};

    use super::{FOLDER, Found, find, included};
    use crate::fsops::Loops;
    use crate::inspect::RealHost;
    use crate::inspect::testing::*;
    use crate::skip::skip;

    const CONFIG_FILE: &str = "a configuration file cannot be read";

    const CONFIG_FOLDER: &str = "a configuration folder cannot be read";

    const MISSING_INCLUDE: &str = "an included file is missing";

    const PATTERN: &str = "an include has a path that the helper does not read";

    fn unset() -> Result<String, String> {
        Ok("unset".to_string())
    }

    fn value(text: &str) -> Result<String, String> {
        Ok(text.to_string())
    }

    fn cannot(text: &str) -> Result<String, String> {
        Err(text.to_string())
    }

    /// For each listed key: no file at all is `unset`, a main file that is a folder or that the
    /// helper may not open is an error.
    #[test]
    fn config_value_tells_a_missing_file_from_an_unreadable_one() {
        for (id, key) in CONFIG_KEYS {
            let read = |fake: Fake| fake.read(Fact::ConfigValue, Some(&format!("{id} {key}")));
            assert_eq!(read(Fake::new()), unset(), "{id} {key}");
            let file = config_file(id).unwrap();
            for main in file.main.debian {
                assert_eq!(
                    read(Fake::new().denied(main)),
                    cannot(CONFIG_FILE),
                    "{main}"
                );
                assert_eq!(
                    read(Fake::new().folder(main, &[])),
                    cannot(CONFIG_FILE),
                    "{main}"
                );
            }
            for folder in file.drop_ins {
                assert_eq!(read(Fake::new().folder(folder, &[])), unset(), "{folder}");
                assert_eq!(
                    read(Fake::new().denied(folder)),
                    cannot(CONFIG_FOLDER),
                    "{folder}"
                );
                // A drop-in that is gone since the listing, which is also a link to nothing.
                assert_eq!(
                    read(Fake::new().folder(folder, &["a.conf"])),
                    cannot(CONFIG_FILE),
                    "{folder}"
                );
                let path = format!("{folder}/a.conf");
                assert_eq!(
                    read(Fake::new().folder(folder, &["a.conf"]).denied(&path)),
                    cannot(CONFIG_FILE),
                    "{path}"
                );
                // A file with another suffix is not read.
                assert_eq!(
                    read(Fake::new().folder(folder, &["a.conf.bak"])),
                    unset(),
                    "{folder}"
                );
            }
        }
    }

    #[test]
    fn the_main_pwquality_file_beats_its_drop_ins() {
        const FOLDER: &str = "/etc/security/pwquality.conf.d";
        let host = Fake::new()
            .folder(FOLDER, &["20.conf", "10.conf"])
            .file(&format!("{FOLDER}/10.conf"), "minlen = 10\ndifok = 1\n")
            .file(&format!("{FOLDER}/20.conf"), "minlen = 20\ndifok = 2\n")
            .file("/etc/security/pwquality.conf", "minlen = 14\n");
        let read = |key: &str| host.read(Fact::ConfigValue, Some(&format!("pwquality {key}")));
        assert_eq!(read("minlen"), value("14"));
        assert_eq!(read("difok"), value("2"));
        assert_eq!(read("minclass"), unset());
    }

    #[test]
    fn systemd_files_of_the_four_folders() {
        const FOLDERS: [&str; 4] = [
            "/etc/systemd",
            "/run/systemd",
            "/usr/local/lib/systemd",
            "/usr/lib/systemd",
        ];
        let storage = |host: &Fake| host.read(Fact::ConfigValue, Some("journald Storage"));
        let text = |value: &str| format!("[Journal]\nStorage={value}\n");
        // The first main file that exists is the only one.
        let mut host = Fake::new();
        for (folder, name) in FOLDERS
            .iter()
            .zip(["auto", "volatile", "none", "persistent"])
            .rev()
        {
            host = host.file(&format!("{folder}/journald.conf"), &text(name));
            assert_eq!(storage(&host), value(name), "{folder}");
        }
        // A main file that is a link to /dev/null is empty, and hides the ones after it.
        let masked = Fake::new()
            .null("/etc/systemd/journald.conf")
            .file("/usr/lib/systemd/journald.conf", &text("none"));
        assert_eq!(storage(&masked), unset());
        // The drop-ins of all folders in the order of their names, the first folder first.
        let host = Fake::new()
            .file("/etc/systemd/journald.conf", &text("auto"))
            .folder("/etc/systemd/journald.conf.d", &["50.conf"])
            .file("/etc/systemd/journald.conf.d/50.conf", &text("volatile"))
            .folder("/usr/lib/systemd/journald.conf.d", &["10.conf", "50.conf"])
            .file(
                "/usr/lib/systemd/journald.conf.d/10.conf",
                &text("persistent"),
            )
            .file("/usr/lib/systemd/journald.conf.d/50.conf", &text("none"));
        assert_eq!(storage(&host), value("volatile"));
        // A drop-in that is a link to /dev/null hides the same name in the later folders.
        let masked = Fake::new()
            .folder("/etc/systemd/journald.conf.d", &["50.conf"])
            .null("/etc/systemd/journald.conf.d/50.conf")
            .folder("/usr/lib/systemd/journald.conf.d", &["10.conf", "50.conf"])
            .file(
                "/usr/lib/systemd/journald.conf.d/10.conf",
                &text("persistent"),
            )
            .file("/usr/lib/systemd/journald.conf.d/50.conf", &text("none"));
        assert_eq!(storage(&masked), value("persistent"));
        // For any other program, the null device is no regular file.
        let host = Fake::new().null("/etc/login.defs");
        assert_eq!(
            host.read(Fact::ConfigValue, Some("login_defs UMASK")),
            cannot(CONFIG_FILE)
        );
    }

    /// The two chrony folders of one line, and the `server` lines of a `sourcedir`.
    #[test]
    fn chrony_folders() {
        let host = Fake::new()
            .file(
                "/etc/chrony/chrony.conf",
                "sourcedir /run/s /etc/s /none\nserver main\n",
            )
            .folder("/run/s", &["a.sources", "b.conf"])
            .folder("/etc/s", &["b.sources", "a.sources"])
            .file("/run/s/a.sources", "server first maxpoll 14\n")
            .file("/etc/s/a.sources", "server hidden maxpoll 20\n")
            .file("/etc/s/b.sources", "pool second\n");
        let read =
            |host: &Fake, key: &str| host.read(Fact::ConfigValue, Some(&format!("chrony {key}")));
        assert_eq!(read(&host, "server"), value("first main second"));
        assert_eq!(read(&host, "maxpoll"), value("14"));
        assert_eq!(
            read(&host.denied("/etc/s"), "server"),
            cannot(CONFIG_FOLDER)
        );
        let relative = Fake::new().file("/etc/chrony/chrony.conf", "confdir conf.d\n");
        assert_eq!(read(&relative, "user"), cannot(PATTERN));
    }

    /// Each case of a missing include: the include line, the main file, the key, and the result
    /// for a pattern with no match in a folder that exists, for a missing folder and for a
    /// missing file.
    #[test]
    fn missing_includes() {
        let missing = || cannot(MISSING_INCLUDE);
        type Case = (
            &'static str,
            &'static str,
            &'static str,
            [Result<String, String>; 2],
        );
        let rsyslog = "/etc/rsyslog.conf";
        let ssh = "/etc/ssh/ssh_config";
        let chrony = "/etc/chrony/chrony.conf";
        let aide = "/etc/aide/aide.conf";
        let cases: [Case; 10] = [
            (
                rsyslog,
                "rsyslog input_imtcp",
                "$IncludeConfig /d/*.conf\n",
                [unset(), unset()],
            ),
            (
                rsyslog,
                "rsyslog input_imtcp",
                "include(file=\"/d/*.conf\")\n",
                [unset(), unset()],
            ),
            (
                ssh,
                "ssh_client Ciphers",
                "Include /d/*.conf\n",
                [unset(), unset()],
            ),
            (
                chrony,
                "chrony user",
                "include /d/*.conf\n",
                [unset(), missing()],
            ),
            (chrony, "chrony user", "confdir /d\n", [unset(), unset()]),
            (
                chrony,
                "chrony server",
                "sourcedir /d\n",
                [unset(), unset()],
            ),
            (
                aide,
                "aide /usr/sbin/auditctl",
                "@@include /d .*\n",
                [unset(), missing()],
            ),
            (
                aide,
                "aide /usr/sbin/auditctl",
                "@@x_include /d .*\n",
                [unset(), missing()],
            ),
            // The folder of a pattern is the one in front of its first metacharacter.
            (
                rsyslog,
                "rsyslog input_imtcp",
                "$IncludeConfig /d/*/x.conf\n",
                [unset(), unset()],
            ),
            (
                chrony,
                "chrony user",
                "include /d/x?/a.conf\n",
                [unset(), missing()],
            ),
        ];
        for (main, key, line, [empty, absent]) in cases {
            let host = || Fake::new().file(main, line);
            let read = |host: Fake| host.read(Fact::ConfigValue, Some(key));
            assert_eq!(read(host().folder("/d", &[])), empty, "{line}");
            assert_eq!(read(host()), absent, "{line}");
            assert_eq!(read(host().denied("/d")), cannot(CONFIG_FOLDER), "{line}");
        }
        let optional = "include(file=\"/d/a.conf\" mode=\"optional\")\n";
        for (main, key, line, want) in [
            (
                rsyslog,
                "rsyslog input_imtcp",
                "$IncludeConfig /d/a.conf\n",
                missing(),
            ),
            (
                rsyslog,
                "rsyslog input_imtcp",
                "include(file=\"/d/a.conf\")\n",
                missing(),
            ),
            (rsyslog, "rsyslog input_imtcp", optional, unset()),
            (ssh, "ssh_client Ciphers", "Include /d/a.conf\n", unset()),
            (chrony, "chrony user", "include /d/a.conf\n", missing()),
            (
                aide,
                "aide /usr/sbin/auditctl",
                "@@include /d/a.conf\n",
                missing(),
            ),
        ] {
            let host = || Fake::new().file(main, line);
            let read = |host: Fake| host.read(Fact::ConfigValue, Some(key));
            assert_eq!(read(host().folder("/d", &[])), want, "{line}");
            assert_eq!(read(host()), want, "{line}");
            assert_eq!(
                read(host().denied("/d/a.conf")),
                cannot(CONFIG_FILE),
                "{line}"
            );
        }
    }

    /// A path that the pattern found and that is gone at the read, also a link to nothing.
    #[test]
    fn an_included_file_that_is_gone() {
        for (main, key, line) in [
            (
                "/etc/rsyslog.conf",
                "rsyslog input_imtcp",
                "$IncludeConfig /d/*.conf",
            ),
            (
                "/etc/ssh/ssh_config",
                "ssh_client Ciphers",
                "Include /d/*.conf",
            ),
            (
                "/etc/chrony/chrony.conf",
                "chrony user",
                "include /d/*.conf",
            ),
            ("/etc/chrony/chrony.conf", "chrony user", "confdir /d"),
            (
                "/etc/aide/aide.conf",
                "aide /usr/sbin/auditctl",
                "@@include /d .*",
            ),
        ] {
            let host = Fake::new()
                .file(main, &format!("{line}\n"))
                .folder("/d", &["a.conf"])
                .matching("/d/*.conf", &["/d/a.conf"]);
            assert_eq!(
                host.read(Fact::ConfigValue, Some(key)),
                cannot(CONFIG_FILE),
                "{line}"
            );
        }
        // A file whose name is the pattern itself is a match.
        let host = Fake::new()
            .file("/etc/ssh/ssh_config", "Include /d/*.conf\n")
            .folder("/d", &["*.conf"])
            .matching("/d/*.conf", &["/d/*.conf"])
            .file("/d/*.conf", "Ciphers a\n");
        assert_eq!(
            host.read(Fact::ConfigValue, Some("ssh_client Ciphers")),
            value("a")
        );
    }

    /// A folder below the first one of the pattern that cannot be read is no pattern without a match.
    #[test]
    fn a_closed_folder_of_a_pattern() {
        let pattern = "/d/*/x.conf";
        for (main, key, line) in [
            ("/etc/rsyslog.conf", "rsyslog input_imtcp", "$IncludeConfig"),
            ("/etc/ssh/ssh_config", "ssh_client Ciphers", "Include"),
            ("/etc/chrony/chrony.conf", "chrony user", "include"),
        ] {
            let mut host = Fake::new()
                .file(main, &format!("{line} {pattern}\n"))
                .folder("/d", &["sub"]);
            let read = |host: &Fake| host.read(Fact::ConfigValue, Some(key));
            assert_eq!(read(&host), unset(), "{line}");
            host.closed.insert(pattern.to_string());
            assert_eq!(read(&host), cannot(CONFIG_FOLDER), "{line}");
        }
    }

    /// The same on real folders.
    #[test]
    fn find_reports_a_closed_folder() {
        if rustix::process::getuid().is_root() {
            skip("root reads every folder");
            return;
        }
        let base =
            std::env::temp_dir().join(format!("seawall-helper-files-{}", std::process::id()));
        let closed = base.join("closed");
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::write(closed.join("x.conf"), "").unwrap();
        let mode = |mode| std::fs::set_permissions(&closed, Permissions::from_mode(mode)).unwrap();
        let pattern = format!("{}/*/x.conf", base.display());
        mode(0o000);
        let denied = find(&RealHost::new(), &pattern, Loops::Skip);
        mode(0o700);
        let open = find(&RealHost::new(), &pattern, Loops::Skip);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(matches!(denied, Err(FOLDER)));
        assert!(matches!(open, Ok(Found::Files(paths)) if paths == [closed.join("x.conf")]));
    }

    /// A link to itself next to the folder of the file does not hide the file from ssh and rsyslog.
    /// chrony 4.2 stops there, so it is an error for chrony.
    #[test]
    fn a_looping_link_is_an_error_for_chrony_only() {
        let base = std::env::temp_dir().join(format!("seawall-helper-loop-{}", std::process::id()));
        let open = base.join("ok");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::write(open.join("x.conf"), "# x\n").unwrap();
        symlink("loop", base.join("loop")).unwrap();
        let read = ["*/x.conf", "*/*.conf"].map(|pattern| {
            let path = format!("{}/{pattern}", base.display());
            let rsyslog = Include::Rsyslog {
                path: path.clone(),
                optional: false,
            };
            [
                Include::SshClient(path.clone()),
                rsyslog,
                Include::Chrony(path),
            ]
            .map(|include| included(&RealHost::new(), &include))
        });
        std::fs::remove_dir_all(&base).unwrap();
        for [ssh, rsyslog, chrony] in read {
            assert_eq!(ssh.unwrap(), ["# x\n"]);
            assert_eq!(rsyslog.unwrap(), ["# x\n"]);
            assert_eq!(chrony.unwrap_err(), FOLDER);
        }
    }

    #[test]
    fn included_files_are_read() {
        let input = "input(type=\"imtcp\")\n";
        let imtcp = |host: Fake| host.read(Fact::ConfigValue, Some("rsyslog input_imtcp"));
        let main = |line: &str| {
            Fake::new()
                .file("/etc/rsyslog.conf", &format!("{line}\n"))
                .folder("/d", &["a.conf", "sub"])
                .folder("/d/sub", &["b.conf"])
                .folder("/", &["d", "d.old"])
                .folder("/d.old", &["c.conf"])
                .matching("/d/*.conf", &["/d/a.conf"])
                .matching("/d*", &["/d", "/d.old"])
                .matching("/d/*", &["/d/a.conf", "/d/sub"])
                .matching("/d/sub/*", &["/d/sub/b.conf"])
                .matching("/d.old/*", &["/d.old/c.conf"])
                .file("/d/a.conf", "# nothing\n")
                .file("/d/sub/b.conf", "# nothing\n")
                .file("/d.old/c.conf", "# nothing\n")
        };
        assert_eq!(
            imtcp(main("$IncludeConfig /d/*.conf").file("/d/a.conf", input)),
            value("present")
        );
        // A folder stands for the files in it, and for those of its folders.
        for line in [
            "$IncludeConfig /d",
            "$IncludeConfig /d/",
            "include(file=\"/d\")",
        ] {
            assert_eq!(imtcp(main(line)), unset(), "{line}");
            for path in ["/d/a.conf", "/d/sub/b.conf"] {
                assert_eq!(
                    imtcp(main(line).file(path, input)),
                    value("present"),
                    "{line} {path}"
                );
            }
        }
        // rsyslog puts a * after the path as it is written.
        let old = |line: &str| imtcp(main(line).file("/d.old/c.conf", input));
        assert_eq!(old("$IncludeConfig /d"), value("present"));
        assert_eq!(old("$IncludeConfig /d/"), unset());
        // Folders that hold each other end.
        let circle = Fake::new()
            .file("/etc/rsyslog.conf", "$IncludeConfig /d/\n")
            .folder("/d", &["d"])
            .matching("/d/*", &["/d"]);
        assert_eq!(
            imtcp(circle),
            cannot("the included folders are nested too deeply")
        );
        for line in [
            "$IncludeConfig d/*.conf",
            "$IncludeConfig a.conf",
            "$IncludeConfig /d/[[:alpha:]]",
            "$IncludeConfig /d/[^a]*.conf",
            "$IncludeConfig /d/a\\.conf",
        ] {
            assert_eq!(imtcp(main(line)), cannot(PATTERN), "{line}");
        }
    }

    #[test]
    fn aide_reads_the_matching_files_of_a_folder() {
        let line = "/usr/sbin/auditctl p+i+n\n";
        let host = |include: &str| {
            Fake::new()
                .file("/etc/aide/aide.conf", &format!("{include}\n"))
                .folder("/d", &["b", "a_1", "sub", "null"])
                .folder("/d/sub", &[])
                .null("/d/null")
                .file("/d/a_1", "/bin R\n")
                .file("/d/b", "/bin R\n")
        };
        let read = |host: Fake| host.read(Fact::ConfigValue, Some("aide /usr/sbin/auditctl"));
        // A folder and a device in the folder are no error.
        assert_eq!(read(host("@@include /d .*")), unset());
        assert_eq!(
            read(host("@@include /d .*").file("/d/b", line)),
            value("present")
        );
        assert_eq!(
            read(host("@@include /d ^[a-z_0-9]+$").file("/d/a_1", line)),
            value("present")
        );
        assert_eq!(read(host("@@include /d ^a").file("/d/b", line)), unset());
        assert_eq!(
            read(host("@@include /d/b").file("/d/b", line)),
            value("present")
        );
        // aide runs a file only for @@x_include, and only when its owner can execute it. The helper
        // does not run it. In every other case, a `#!` line is a comment.
        for text in [line.to_string(), format!("#!/bin/sh\n{line}")] {
            for (include, runs) in [
                ("@@x_include /d .*", true),
                ("@@x_include /d/b", true),
                ("@@include /d .*", false),
                ("@@include /d/b", false),
            ] {
                let plain = host(include).file("/d/b", &text);
                assert_eq!(read(plain), value("present"), "{include}: {text:?}");
                let program = host(include).file("/d/b", &text).executable("/d/b");
                let want = if runs { unset() } else { value("present") };
                assert_eq!(read(program), want, "{include}, executable: {text:?}");
            }
        }
        // An error at the read of the mode ends the fact. Only @@x_include reads the mode.
        for (include, want) in [
            ("@@x_include /d .*", cannot(CONFIG_FILE)),
            ("@@x_include /d/b", cannot(CONFIG_FILE)),
            ("@@include /d .*", value("present")),
            ("@@include /d/b", value("present")),
        ] {
            let fake = host(include).file("/d/b", line).no_mode("/d/b");
            assert_eq!(read(fake), want, "{include}, mode not readable");
        }
        // A folder has the execute bit too, and is no file.
        assert_eq!(
            read(host("@@x_include /d").executable("/d")),
            cannot(CONFIG_FILE)
        );
        assert_eq!(read(host("@@include /d (a|b)")), cannot(PATTERN));
        assert_eq!(read(host("@@include d .*")), cannot(PATTERN));
        assert_eq!(read(host("@@include b")), cannot(PATTERN));
    }

    /// auditd reads the plugin files only by their names, and it skips a folder. The helper opens them
    /// only when auditd writes no file.
    #[test]
    fn the_plugin_files_of_auditd() {
        const MAIN: &str = "/etc/audit/auditd.conf";
        const PLUGINS: &str = "/etc/audit/plugins.d";
        let active = "active = yes\npath = /sbin/audisp-remote\n";
        let read = |host: Fake| host.read(Fact::ConfigValue, Some("auditd write_logs"));
        let host = |main: &str, name: &str| {
            Fake::new()
                .file(MAIN, main)
                .folder(PLUGINS, &["sub", name])
                .folder(&format!("{PLUGINS}/sub"), &[])
        };
        let off = "write_logs = no\n";
        for (name, want) in [
            ("au-remote.conf", "sent"),
            ("site", "sent"),
            ("au-remote.conf.dpkg-dist", "no"),
            (".au-remote.conf", "no"),
        ] {
            let path = format!("{PLUGINS}/{name}");
            assert_eq!(
                read(host(off, name).file(&path, active)),
                value(want),
                "{name}"
            );
        }
        assert_eq!(read(Fake::new().file(MAIN, off)), value("no"));
        assert_eq!(
            read(Fake::new().file(MAIN, off).denied(PLUGINS)),
            cannot(CONFIG_FOLDER)
        );
        let relative = Fake::new().file(MAIN, "write_logs = no\nplugin_dir = plugins.d\n");
        assert_eq!(read(relative), cannot(PATTERN));
        let closed = format!("{PLUGINS}/a.conf");
        let closed = |main| host(main, "a.conf").file(&closed, active).denied(&closed);
        assert_eq!(read(closed(off)), cannot(CONFIG_FILE));
        assert_eq!(read(closed("write_logs = yes\n")), value("yes"));
    }

    /// The releases of aide differ on a `!/` line that matches a folder above the path. With no
    /// version, the line counts.
    #[test]
    fn the_version_of_aide_comes_from_dpkg() {
        let key = Some("aide /usr/sbin/auditctl");
        let host = || {
            let text = "/usr/sbin/auditctl$ p+i\n!/usr/sbin$\n";
            Fake::new().file("/etc/aide/aide.conf", text)
        };
        let read = |host: Fake| host.read(Fact::ConfigValue, key);
        let with = |code, out: &str| read(host().program(&dpkg("aide"), code, out));
        assert_eq!(with(0, "installed 0.19.1-2+deb13u6\n"), value("present"));
        for (code, out) in [
            (0, "installed 0.18.3-1+deb12u5\n"),
            (0, "half-installed 0.19.1-2+deb13u6\n"),
            (0, "config-files 0.19.1-2+deb13u6\n"),
            (0, ""),
            (1, ""),
            (2, "installed 0.19.1-2+deb13u6\n"),
        ] {
            assert_eq!(with(code, out), unset(), "{code} {out:?}");
        }
        // A program that is missing, and one that is killed.
        assert_eq!(read(host()), unset());
        assert_eq!(read(host().signal(&dpkg("aide"))), unset());
        // Only an aide.conf that exists needs the version.
        for (host, key) in [
            (Fake::new(), "aide /usr/sbin/auditctl"),
            (
                Fake::new().file("/etc/login.defs", "UMASK 027\n"),
                "login_defs UMASK",
            ),
        ] {
            host.read(Fact::ConfigValue, Some(key)).unwrap();
            assert!(host.ran.borrow().is_empty(), "{key}");
        }
    }

    #[test]
    fn limits_reads_the_main_file_then_the_folder() {
        const MAIN: &str = "/etc/security/limits.conf";
        const FOLDER: &str = "/etc/security/limits.d";
        let core = |host: &Fake| host.read(Fact::Limits, Some("core"));
        assert_eq!(core(&Fake::new()), unset());
        let host = Fake::new()
            .file(MAIN, "* hard core 1\n")
            .folder(FOLDER, &["20.conf", "10.conf", "30.txt", ".40.conf"])
            .file(&format!("{FOLDER}/10.conf"), "* hard core 10\n")
            .file(&format!("{FOLDER}/20.conf"), "* hard core unlimited\n");
        assert_eq!(core(&host), value("unlimited"));
        assert_eq!(
            *host.read.borrow(),
            [
                MAIN,
                "/etc/security/limits.d/10.conf",
                "/etc/security/limits.d/20.conf"
            ]
            .map(PathBuf::from)
        );
        assert_eq!(core(&Fake::new().denied(MAIN)), cannot(CONFIG_FILE));
        assert_eq!(core(&Fake::new().folder(MAIN, &[])), cannot(CONFIG_FILE));
        assert_eq!(core(&Fake::new().denied(FOLDER)), cannot(CONFIG_FOLDER));
        assert_eq!(
            core(&Fake::new().folder(FOLDER, &["a.conf"])),
            cannot(CONFIG_FILE)
        );
    }

    #[test]
    fn pam_files_come_from_two_folders() {
        const PAM_FILE: &str = "a PAM file cannot be read";
        const PAM_MISSING: &str = "an included PAM file is missing";
        let rule = |module: &str| format!("auth required {module}\n");
        let login = |host: &Fake| host.read(Fact::PamStack, Some("login"));
        assert_eq!(login(&Fake::new()), value("absent"));
        assert_eq!(
            login(&Fake::new().file("/etc/pam.d/login", "# none\n")),
            value("none")
        );
        // The service: /usr/lib/pam.d counts only without a file in /etc/pam.d.
        let vendor = Fake::new().file("/usr/lib/pam.d/login", &rule("vendor.so"));
        assert_eq!(login(&vendor), value("auth required vendor.so -"));
        let both = vendor.file("/etc/pam.d/login", &rule("etc.so"));
        assert_eq!(login(&both), value("auth required etc.so -"));
        // A file in /etc/pam.d that cannot be read never falls back.
        assert_eq!(
            login(
                &Fake::new()
                    .denied("/etc/pam.d/login")
                    .file("/usr/lib/pam.d/login", &rule("v.so"))
            ),
            cannot(PAM_FILE)
        );
        assert_eq!(
            login(&Fake::new().folder("/etc/pam.d/login", &[])),
            cannot(PAM_FILE)
        );
        for (line, vendor_counts) in [
            ("auth include extra", true),
            ("auth substack extra", true),
            ("@include extra", false),
        ] {
            let host = || Fake::new().file("/etc/pam.d/login", &format!("{line}\n"));
            let in_vendor = host().file("/usr/lib/pam.d/extra", &rule("vendor.so"));
            let want = if vendor_counts {
                value("auth required vendor.so -")
            } else {
                cannot(PAM_MISSING)
            };
            assert_eq!(login(&in_vendor), want, "{line}");
            let in_both = in_vendor.file("/etc/pam.d/extra", &rule("etc.so"));
            assert_eq!(login(&in_both), value("auth required etc.so -"), "{line}");
            assert_eq!(login(&host()), cannot(PAM_MISSING), "{line}");
            assert_eq!(
                login(&host().denied("/etc/pam.d/extra")),
                cannot(PAM_FILE),
                "{line}"
            );
        }
        let path = Fake::new().file("/etc/pam.d/login", "auth include ../shadow\n");
        assert_eq!(login(&path), cannot("a PAM include names a path"));
    }

    /// The stacks of the default machines, and the limits on their size.
    #[test]
    fn pam_stack_reads_the_fixtures() {
        for machine in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
            let mut host = Fake::new();
            for name in fixture_names("pam", &format!("{machine}.")) {
                let service = name.strip_prefix(&format!("{machine}.")).unwrap();
                host = host.file(&format!("/etc/pam.d/{service}"), &fixture("pam", &name));
            }
            for (service, _) in PAM_SERVICES {
                let stack = host.read(Fact::PamStack, Some(service)).unwrap();
                assert!(
                    stack.contains("pam_unix.so"),
                    "{machine} {service}: {stack}"
                );
                assert!(!stack.contains("seawall-fixture-secret"), "{stack}");
            }
        }
        let rules = |n: usize, module: &str| {
            let text = format!("auth required {module}\n").repeat(n);
            Fake::new()
                .file("/etc/pam.d/su", &text)
                .read(Fact::PamStack, Some("su"))
        };
        assert!(rules(4096, "pam_unix.so").is_ok());
        assert_eq!(
            rules(4097, "pam_unix.so"),
            cannot("the PAM stack has too many rules")
        );
        // Fewer rules, over the output limit.
        assert_eq!(
            rules(4096, &"m".repeat(64)),
            cannot("the value has an unexpected form")
        );
    }

    /// No value and no reason of the three facts holds a secret of the files.
    #[test]
    fn no_secret_in_a_reason() {
        let secret = "seawall-fixture-secret-0";
        for (id, key) in CONFIG_KEYS {
            let file = config_file(id).unwrap();
            for text in [
                format!("{key} {secret}\n"),
                format!("{key} = \"{secret}\n"),
                format!("{secret}\n"),
                format!(
                    "include /{secret}/*.conf\n$IncludeConfig {secret}\nInclude %{secret}\n@@include {secret}\n"
                ),
            ] {
                let host = Fake::new().file(file.main.debian[0], &text);
                if let Err(reason) = host.read(Fact::ConfigValue, Some(&format!("{id} {key}"))) {
                    assert!(!reason.contains(secret), "{id} {key}: {reason}");
                }
            }
        }
        for line in [
            format!("auth include {secret}"),
            format!("{secret} required pam_unix.so"),
            format!("auth required pam_unix.so password={secret}"),
        ] {
            let host = Fake::new().file("/etc/pam.d/su", &line);
            let (Ok(text) | Err(text)) = host.read(Fact::PamStack, Some("su"));
            assert!(!text.contains(secret), "{text}");
        }
    }
}
