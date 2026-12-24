//! `shells` and `root_path`: files that set up a login shell, and `UID_MIN` for `accounts`. The files
//! of `shell_settings` are read in [`login_shell`](super::login_shell).

use super::{FileMeta, ParseError, id, is_space, word};

// --- /etc/shells -------------------------------------------------------------------------------

/// The value of `shells`: the path of each line of `/etc/shells`, as `getusershell` reads it. A
/// path goes from the first `/` to a blank or a `#`, and a `#` before it skips the line.
pub fn shells(text: &str) -> String {
    let paths: Vec<String> = text
        .split('\n')
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("");
            let path = &line[line.find('/')?..];
            Some(word(path.split(is_space).next().unwrap_or(path)))
        })
        .collect();
    or_none(paths)
}

fn or_none(lines: Vec<String>) -> String {
    if lines.is_empty() {
        "none".to_string()
    } else {
        lines.join("\n")
    }
}

// --- /etc/login.defs and /etc/environment --------------------------------------------------------

/// The value of the last entry `name` of `/etc/login.defs`, as the shadow tools read it: blanks
/// and quotes before the value are dropped, and a quote ends it. A name with no value is no entry.
pub fn login_defs_value<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.split('\n')
        .filter_map(|line| {
            let line = line.trim_end_matches(is_space);
            let (key, value) = line
                .trim_start_matches([' ', '\t'])
                .split_once([' ', '\t'])?;
            let value = value.trim_start_matches([' ', '"', '\t']);
            (key == name).then(|| value.split('"').next().unwrap_or(value))
        })
        .next_back()
}

/// `UID_MIN` of `/etc/login.defs`: 1000 with no entry, the default of `useradd`. A value that
/// is not a decimal number without a leading zero is an error, because the shadow tools read
/// `02000` as octal and `0x900` as hexadecimal.
pub fn uid_min(login_defs: &str) -> Result<u32, ParseError> {
    match login_defs_value(login_defs, "UID_MIN") {
        None => Ok(1000),
        Some(value) => id(value)
            .filter(|n| n.to_string() == value)
            .ok_or(ParseError(
                "UID_MIN of /etc/login.defs is not a decimal number",
            )),
    }
}

/// The value of `PATH` in `/etc/environment`, as `pam_env` reads it. An `export` before the name
/// is dropped, and a `#` ends the value. A quote at the start of the value is dropped, and then
/// also one at its end. The last line of the name counts, and one with no `=` removes it. A line
/// that ends in a backslash is an error, because the `pam_env` versions of the distributions
/// join it to the next line in different ways.
pub fn environment_path(text: &str) -> Result<Option<String>, ParseError> {
    let mut path = None;
    for line in text.split('\n') {
        let line = line.trim_start_matches([' ', '\t']);
        if line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let line = line.split('#').next().unwrap_or("");
        if line.trim_end_matches(is_space).ends_with('\\') {
            return Err(ParseError(
                "a line of /etc/environment continues on the next line",
            ));
        }
        match line.split_once('=') {
            Some(("PATH", value)) => {
                let value = match value.strip_prefix(['"', '\'']) {
                    Some(rest) => rest.strip_suffix(['"', '\'']).unwrap_or(rest),
                    None => value,
                };
                path = Some(value.to_string());
            }
            None if line == "PATH" => path = None,
            _ => {}
        }
    }
    Ok(path)
}

/// Root's `PATH` with no `ENV_SUPATH`: the built-in folders of `su` on Debian 13 and Ubuntu 24.04
/// and of `login` on Debian 13, then the two that only `login` on Ubuntu 24.04 adds.
const DEFAULT_SUPATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Whether the last entry `name` of `/etc/login.defs` is the name alone, with no value.
fn login_defs_name_alone(text: &str, name: &str) -> bool {
    text.split('\n')
        .map(|line| {
            line.trim_end_matches(is_space)
                .trim_start_matches([' ', '\t'])
        })
        .filter_map(|line| match line.split_once([' ', '\t']) {
            Some((key, _)) => (key == name).then_some(false),
            None => (line == name).then_some(true),
        })
        .next_back()
        .unwrap_or(false)
}

/// The folders of `root_path`, each once: those of `ENV_SUPATH` in `/etc/login.defs`, with or
/// without `PATH=`, or the built-in ones with no such entry, then those of `PATH` in
/// `/etc/environment`. An empty element is the current folder, `.`.
///
/// With the name `ENV_SUPATH` alone in its last entry, `su` gives root an empty `PATH`, which is
/// the current folder, so `.` comes first. A `PATH` in `/etc/environment` replaces the empty one for
/// a login through `su`. The `.` stays in that case, as the folders of an `ENV_SUPATH` with a value
/// do: the entry takes effect as soon as that `PATH` goes away. The folders of an entry before it, or
/// the built-in ones, stay too, because the programs that read the file do not all treat the name
/// alone in the same way. So the list can hold too much, and never too little.
pub fn root_folders(login_defs: &str, environment: &str) -> Result<Vec<String>, ParseError> {
    let current = login_defs_name_alone(login_defs, "ENV_SUPATH").then(|| ".".to_string());
    let supath = login_defs_value(login_defs, "ENV_SUPATH").unwrap_or(DEFAULT_SUPATH);
    let supath = supath.strip_prefix("PATH=").unwrap_or(supath).to_string();
    let mut folders: Vec<String> = Vec::new();
    for path in [current, Some(supath), environment_path(environment)?]
        .into_iter()
        .flatten()
    {
        for folder in path.split(':') {
            let folder = if folder.is_empty() { "." } else { folder };
            if !folders.iter().any(|known| known == folder) {
                folders.push(folder.to_string());
            }
        }
    }
    Ok(folders)
}

/// The value of `root_path`: one line per folder of [`root_folders`]. `place` gives the type of a
/// path after links, or `absent`, and the metadata of the folder that decides who can change what
/// root runs from there. It is called only with a path that starts with `/`. `owner` and `group`
/// give the names of a UID and a GID.
pub fn root_path_value<E>(
    folders: &[String],
    mut place: impl FnMut(&str) -> Result<(&'static str, FileMeta), E>,
    owner: impl Fn(u32) -> String,
    group: impl Fn(u32) -> String,
) -> Result<String, E> {
    let mut lines = Vec::with_capacity(folders.len());
    for folder in folders {
        let rest = if !folder.starts_with('/') {
            "relative - - -".to_string()
        } else {
            let (kind, meta) = place(folder)?;
            format!(
                "{kind} {:04o} {} {}",
                meta.mode,
                owner(meta.uid),
                group(meta.gid)
            )
        };
        lines.push(format!("{} {rest}", word(folder)));
    }
    Ok(lines.join("\n"))
}
