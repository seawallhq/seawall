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
use protocol::tables::{ConfigFile, ConfigParser, config_file};

use crate::fsops::{FsError, Kind};
use crate::inspect::{Cannot, Host};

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
    let texts = texts(host, file)?;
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

/// The expanded stack of a service.
pub(crate) fn pam_stack(host: &dyn Host, service: &str) -> Result<String, Cannot> {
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
fn texts(host: &dyn Host, file: &ConfigFile) -> Read<Texts> {
    let masks = matches!(file.parser, ConfigParser::Systemd { .. });
    let text = |path: &Path| {
        if masks && host.kind(path).map_err(|_| FILE)? == Some(Kind::Null) {
            return Ok(Some(String::new()));
        }
        read(host, path)
    };
    let mut found = Texts::default();
    for path in file.main {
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
        Include::SshClient(path) => match find(host, path)? {
            Found::Files(paths) => paths.iter().map(|p| read_listed(host, p)).collect(),
            Found::NoFolder | Found::NoFile => Ok(Vec::new()),
        },
        Include::Chrony(path) => match find(host, path)? {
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
    let paths = match find(host, &pattern)? {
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
/// because [`Host::glob`] does not tell a folder that it cannot open from an empty one.
fn find(host: &dyn Host, path: &str) -> Read<Found> {
    absolute(path)?;
    let Some(meta) = path.find(['*', '?', '[']) else {
        return Ok(match host.kind(Path::new(path)).map_err(|_| FILE)? {
            Some(_) => Found::Files(vec![PathBuf::from(path)]),
            None => Found::NoFile,
        });
    };
    // `Host::glob` reads these forms in another way than the C library does.
    if path.contains('\\') || path.contains("[:") {
        return Err(PATTERN);
    }
    let folder = &path[..=path[..meta].rfind('/').unwrap_or(0)];
    if names(host, folder)?.is_none() {
        return Ok(Found::NoFolder);
    }
    let paths = host.glob(path);
    // A pattern that matches nothing gives itself.
    if paths == [Path::new(path)] && !host.exists_or_link(Path::new(path)) {
        return Ok(Found::Files(Vec::new()));
    }
    Ok(Found::Files(paths))
}
