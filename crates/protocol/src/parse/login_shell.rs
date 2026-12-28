//! `shell_settings`: the umask and `TMOUT` of an interactive login bash of root, by a static read.
//!
//! Nothing is run, and nothing is evaluated that needs the state of a shell. The reader knows a
//! closed list of lines: plain `umask` and `TMOUT` commands, plain source commands, a few commands
//! that change neither value, and the text of `login_forms.txt`, which holds the commands of the files
//! that the supported releases ship. At any other line it stops with [`Stop::CannotTell`], because
//! that line can change every line after it. The files that bash-completion sources are known as a
//! whole, by the digests of `completion_files.txt`.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::LazyLock;

use super::{all_digits, decimal, word};
use crate::names::SYSTEM_BASHRC;
use crate::sums::sha256_hex;

/// The commands of the shipped login files, without blanks at the start of a line and without
/// comments. An empty line stands between two commands.
const FORMS: &str = include_str!("login_forms.txt");

/// The files that packages of the supported releases ship in `/etc/bash_completion.d`, as `sha256sum`
/// prints them. None of them changes the umask or `TMOUT`. Only the digest counts, not the name.
const COMPLETION_FILES: &str = include_str!("completion_files.txt");

const PROFILE: &str = "/etc/profile";
const PROFILE_D: &str = "/etc/profile.d/";

/// Root's files that a login bash looks for. It reads the first that exists.
pub const ROOT_PROFILES: [&str; 3] = ["/root/.bash_profile", "/root/.bash_login", "/root/.profile"];

/// The files that a source command is followed to, apart from those of `/etc/profile.d` and
/// [`LoginFiles::system_bashrc`].
const FOLLOWED: [&str; 6] = [
    PROFILE,
    "/root/.bash_profile",
    "/root/.bash_login",
    "/root/.profile",
    "/root/.bashrc",
    "/root/.bash_aliases",
];

/// The file of the package bash-completion that sources the files of [`COMPLETION_FOLDERS`].
const COMPLETION: &str = "/usr/share/bash-completion/bash_completion";

/// The folders whose files bash-completion sources, in its order. Only version 2.16 knows the second.
pub const COMPLETION_FOLDERS: [&str; 2] = ["/etc/bash_completion.d", "/usr/etc/bash_completion.d"];

/// The files of the packages bash-completion and byobu that the shipped files source. The reader does
/// not evaluate them. It reads the files of [`COMPLETION_FOLDERS`] when [`COMPLETION`] exists.
const PACKAGES: [&str; 3] = [COMPLETION, "/etc/bash_completion", "/usr/bin/byobu-launch"];

/// Root's files that the package bash-completion reads. The package can be missing, so one that is
/// there and not empty gives no value.
const USER_COMPLETION: &str = "/root/.bash_completion";
const CONFIG_COMPLETION: &str = "/root/.config/bash_completion";

/// With this file, the shipped file of the package byobu starts another program.
const BYOBU_AUTOLAUNCH: &str = "/etc/byobu/autolaunch";

/// How many files the reader follows. A file that sources itself never ends.
const MAX_FILES: usize = 256;

/// How many lines the reader reads, over all files.
const MAX_LINES: usize = 20_000;

/// How many bytes of login files the reader reads before `run-parts`. A program does not start when
/// the environment is too large. Each byte of a plain assignment goes into one value, and a `~` for
/// `/root` makes it at most three times as long, so this limit keeps the environment far below that
/// size. A `~name` counts as a copy, because the home folder of an account has any length.
const MAX_BYTES: usize = 16 * 1024;

/// Commands that change neither value with any plain arguments.
const HARMLESS: [&str; 10] = [
    ":", "true", "echo", "mesg", "stty", "clear", "date", "uptime", "uname", "hostname",
];

/// The other commands of the plain lines.
const COMMANDS: [&str; 9] = [
    "umask", "export", "readonly", "declare", "typeset", "unset", "alias", "source", ".",
];

/// The variables that a plain line can set or unset, apart from `TMOUT` and `PATH`. No text in one of
/// them changes a file, another variable or how bash reads a line. `HISTFILE` is left out, because
/// `HISTFILESIZE=0` empties the file that it names. `LC_BYOBU` and `LC_TERMTYPE` are left out, because
/// a shipped file reads them.
const VARIABLES: [&str; 46] = [
    "EDITOR",
    "VISUAL",
    "PAGER",
    "MANPAGER",
    "LESS",
    "LESSCHARSET",
    "LS_OPTIONS",
    "LS_COLORS",
    "GREP_COLORS",
    "GCC_COLORS",
    "CLICOLOR",
    "COLORTERM",
    "TERM",
    "TZ",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_COLLATE",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "HISTCONTROL",
    "HISTFILESIZE",
    "HISTIGNORE",
    "HISTSIZE",
    "HISTTIMEFORMAT",
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "GOPATH",
    "GOROOT",
    "JAVA_HOME",
    "KUBECONFIG",
    "DEBIAN_FRONTEND",
    "SYSTEMD_EDITOR",
    "SYSTEMD_PAGER",
    "NEEDRESTART_MODE",
];

/// Where the files of a login come from.
pub trait LoginFiles {
    /// Why a file cannot be read.
    type Error;
    /// The file of the system for each interactive shell. `None` when its name is not known. A source
    /// command is followed to no other such file.
    fn system_bashrc(&self) -> Option<&'static str>;
    /// The text of a file, or `None` when there is none. A folder and the null device have an empty
    /// text, because bash goes on after them. With `only_regular`, as after a test with `-f`, any path
    /// that is no regular file counts as none.
    fn read(&mut self, path: &str, only_regular: bool) -> Result<Option<String>, Self::Error>;
    /// The names of `/etc/profile.d/*.sh`.
    fn profile_d(&mut self) -> Result<Vec<String>, Self::Error>;
    /// The names in one of [`COMPLETION_FOLDERS`], in any order. None without the folder. A byte of a
    /// name that is not valid UTF-8 becomes U+FFFD.
    fn completion_files(&mut self, folder: &str) -> Result<Vec<String>, Self::Error>;
}

/// Files by their paths, with the names of Debian.
impl LoginFiles for BTreeMap<String, String> {
    type Error = Infallible;

    fn system_bashrc(&self) -> Option<&'static str> {
        Some(SYSTEM_BASHRC.debian)
    }

    fn read(&mut self, path: &str, _only_regular: bool) -> Result<Option<String>, Infallible> {
        Ok(self.get(path).cloned())
    }

    fn profile_d(&mut self) -> Result<Vec<String>, Infallible> {
        let name = |path: &String| path.strip_prefix(PROFILE_D).map(str::to_string);
        let mut names: Vec<_> = self.keys().filter_map(name).collect();
        names.retain(|name| name.ends_with(".sh") && !name.starts_with('.'));
        Ok(names)
    }

    fn completion_files(&mut self, folder: &str) -> Result<Vec<String>, Infallible> {
        let name = |path: &String| {
            path.strip_prefix(folder)?
                .strip_prefix('/')
                .map(str::to_string)
        };
        Ok(self.keys().filter_map(name).collect())
    }
}

/// Why there is no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop<E> {
    /// A file of the login cannot be read.
    Read(E),
    /// The line can change a value in a way that the reader does not know: `<file> line <number>`.
    CannotTell(String),
}

/// The value of `shell_settings`: the umask after `/etc/profile` and at root's prompt, and `TMOUT`
/// after `/etc/profile`. It asks for a file only when the login reads it.
pub fn shell_settings<F: LoginFiles>(files: &mut F) -> Result<String, Stop<F::Error>> {
    let mut login = Login {
        files,
        names: None,
        changes: Vec::new(),
        followed: 0,
        lines: 0,
        bytes: 0,
        readonly: false,
        path_changed: false,
        aliased: false,
        any_size: false,
        in_folder: false,
        package_in_folder: false,
        completion_read: false,
    };
    if let Some(text) = login.text(PROFILE, false)? {
        login.script(PROFILE, &text)?;
    }
    let system = login.changes.len();
    let readonly = if login.readonly {
        "readonly"
    } else {
        "not-readonly"
    };
    for path in ROOT_PROFILES {
        if let Some(text) = login.text(path, false)? {
            login.script(path, &text)?;
            break;
        }
    }

    let umask = |changes: &[Change]| {
        last_umask(changes).map_or("unset".to_string(), |bits| format!("{bits:03o}"))
    };
    let (system, all) = (&login.changes[..system], &login.changes[..]);
    let tmout = system.iter().rev().find_map(|change| match change.set {
        Set::Tmout(seconds) => Some(seconds),
        _ => None,
    });
    let tmout = tmout
        .flatten()
        .map_or("unset".to_string(), |seconds| seconds.to_string());
    Ok(format!(
        "umask_system {} -\numask_root {} -\ntmout {tmout} {readonly}",
        umask(system),
        umask(all)
    ))
}

/// What a command does to one of the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    Umask(u32),
    /// The seconds, or `None` after `unset`.
    Tmout(Option<u32>),
    Readonly,
}

struct Change {
    set: Set,
    place: String,
}

fn last_umask(changes: &[Change]) -> Option<u32> {
    changes.iter().rev().find_map(|change| match change.set {
        Set::Umask(bits) => Some(bits),
        _ => None,
    })
}

/// A line of a file that is no comment and not empty.
struct Line<'a> {
    number: usize,
    text: &'a str,
}

/// The lines without the blanks around them. Where such a blank has a meaning, it stays, so that the
/// line is on no list: at the end after a backslash, and in an `EOF` that does not end a
/// here-document. Two kinds of lines with a `#` at the start stay too. One has a NUL character. The
/// other is in the shipped here-document, where it is text, and a backslash at its end joins the next
/// line to it.
fn lines(text: &str) -> Vec<Line<'_>> {
    let mut lines: Vec<Line> = Vec::new();
    let mut here_document = false;
    for (i, raw) in text.split('\n').enumerate() {
        let start = raw.trim_start_matches([' ', '\t']);
        let line = match start.trim_end_matches([' ', '\t']) {
            "EOF" if raw.trim_start_matches('\t') != "EOF" => raw,
            line if line.ends_with('\\') => start,
            line => line,
        };
        let goes_on = lines.last().is_some_and(|last| last.text.ends_with('\\'));
        let comment = line.starts_with('#') && !line.contains('\0') && !here_document;
        if goes_on || !(line.is_empty() || comment) {
            lines.push(Line {
                number: i + 1,
                text: line,
            });
        }
        here_document = line == "cat <<-EOF" || (here_document && line != "EOF");
    }
    lines
}

/// The state of the read.
struct Login<'a, F: LoginFiles> {
    files: &'a mut F,
    /// The names of `/etc/profile.d`, after the first command that needs them.
    names: Option<Vec<String>>,
    changes: Vec<Change>,
    followed: usize,
    lines: usize,
    /// The bytes of the files, a file that is read twice counted twice.
    bytes: usize,
    /// `TMOUT` is read-only.
    readonly: bool,
    /// A line put a folder before those of `PATH`, so a program can be another one.
    path_changed: bool,
    /// A line set an alias that no shipped file sets. It can change a command in a file of a package,
    /// which the reader does not read.
    aliased: bool,
    /// A variable can have a value of any size, because it copies another one, holds the home
    /// folder of a named account or comes from `~/.dircolors`.
    any_size: bool,
    /// The files of `/etc/profile.d` are read. Their order depends on the language.
    in_folder: bool,
    /// One of these files sourced a file of a package. An alias of another one can come before it.
    package_in_folder: bool,
    /// The files of [`COMPLETION_FOLDERS`] are read. A second read finds nothing new.
    completion_read: bool,
}

type Read<T, F> = Result<T, Stop<<F as LoginFiles>::Error>>;

impl<F: LoginFiles> Login<'_, F> {
    fn text(&mut self, path: &str, only_regular: bool) -> Read<Option<String>, F> {
        self.files.read(path, only_regular).map_err(Stop::Read)
    }

    fn names(&mut self) -> Read<&[String], F> {
        if self.names.is_none() {
            self.names = Some(self.files.profile_d().map_err(Stop::Read)?);
        }
        Ok(self.names.as_deref().unwrap_or_default())
    }

    /// Reads a file from its first line to its last.
    fn script(&mut self, path: &str, text: &str) -> Read<(), F> {
        let lines = lines(text);
        self.lines += lines.len();
        self.bytes += text.len();
        let bashrc = self.files.system_bashrc();
        let mut rest = &lines[..];
        while let Some(first) = rest.first() {
            let place = |line: &Line| format!("{} line {}", word(path), line.number);
            // bash does not read a file with many NUL characters, also when they are in a comment.
            if self.lines > MAX_LINES || first.text.contains('\0') {
                return Err(Stop::CannotTell(place(first)));
            }
            let count = match form(rest) {
                Ok(count) => {
                    for line in &rest[..count] {
                        self.form_line(line.text, &place(line))?;
                    }
                    count
                }
                Err(known) => {
                    if let Some((count, target, only_regular)) = guarded_source(rest, bashrc) {
                        self.follow(&target, only_regular, &place(first))?;
                        count
                    } else if let Some(actions) = plain_line(first.text, bashrc) {
                        for action in actions {
                            self.act(action, &place(first))?;
                        }
                        1
                    } else {
                        // Of a shipped command that was changed, the first changed line.
                        let changed = rest.get(known).unwrap_or(first);
                        return Err(Stop::CannotTell(place(changed)));
                    }
                }
            };
            rest = &rest[count..];
        }
        Ok(())
    }

    /// The effect of a line of a shipped command.
    fn form_line(&mut self, line: &str, place: &str) -> Read<(), F> {
        let run_parts = line.starts_with("for i in $(run-parts ");
        let program = run_parts || line.contains("eval \"$(");
        let vte = |name: &String| name.starts_with("vte");
        let source = line.strip_prefix(". ");
        let package = source.is_some_and(|source| PACKAGES.contains(&source));
        let large = self.any_size || self.bytes > MAX_BYTES;
        if program && (self.path_changed || self.in_folder)
            || run_parts && large
            || self.aliased && package
            || line.starts_with("for _hook in ") && self.names()?.iter().any(vte)
        {
            return Err(Stop::CannotTell(place.to_string()));
        }
        self.package_in_folder |= self.in_folder && package;
        if run_parts || line == "for i in /etc/profile.d/*.sh; do" {
            self.folder(run_parts, place)?;
        }
        if line.contains(BYOBU_AUTOLAUNCH) {
            // The shipped line tests it with `-e`, so an empty file counts too.
            if self.text(BYOBU_AUTOLAUNCH, false)?.is_some() {
                return Err(Stop::CannotTell(place.to_string()));
            }
        }
        let target = match source {
            Some(COMPLETION | "/etc/bash_completion") => {
                self.completion(place)?;
                return self.no_text(USER_COMPLETION, place);
            }
            Some(r#""${XDG_CONFIG_HOME:-$HOME/.config}/bash_completion""#) => {
                return self.no_text(CONFIG_COMPLETION, place);
            }
            Some(source) => {
                let target = followed_path(source, self.files.system_bashrc());
                // The shipped commands are those of Debian. Another system does not have this file, so
                // nobody knows what it does there.
                if target.is_none() && source == SYSTEM_BASHRC.debian {
                    return Err(Stop::CannotTell(place.to_string()));
                }
                target
            }
            None => None,
        };
        if let Some(target) = target {
            // Each shipped command tests such a file with `-f` first.
            self.follow(&target, true, place)?;
        }
        self.path_changed |= line.starts_with("PATH=\"$HOME");
        self.any_size |= line.contains("dircolors");
        Ok(())
    }

    /// Reads the files that bash-completion sources, once for each login. Without the package, the
    /// login does not read them. The reader takes no value from them: a file that is not on the list
    /// stops it at the first command. The names are sorted, so that the place is the same each time.
    fn completion(&mut self, place: &str) -> Read<(), F> {
        if self.completion_read || self.text(COMPLETION, true)?.is_none() {
            return Ok(());
        }
        self.completion_read = true;
        for folder in COMPLETION_FOLDERS {
            let mut names = self.files.completion_files(folder).map_err(Stop::Read)?;
            names.retain(|name| !skipped_completion(name));
            names.sort();
            for name in names {
                // A name with this character can be another one on the disk. Its read then finds no
                // file, although bash-completion can source one.
                if name.contains(char::REPLACEMENT_CHARACTER) {
                    return Err(Stop::CannotTell(place.to_string()));
                }
                let path = format!("{folder}/{name}");
                let Some(text) = self.text(&path, true)? else {
                    continue;
                };
                self.followed += 1;
                if !plain_name(&name) || self.followed > MAX_FILES {
                    return Err(Stop::CannotTell(place.to_string()));
                }
                if SHIPPED_COMPLETION.contains(sha256_hex(text.as_bytes()).as_str()) {
                    continue;
                }
                if let Some(first) = lines(&text).first() {
                    let place = format!("{path} line {}", first.number);
                    return Err(Stop::CannotTell(place));
                }
            }
        }
        Ok(())
    }

    /// Stops at a file that a package reads and the reader does not, unless it is empty.
    fn no_text(&mut self, path: &str, place: &str) -> Read<(), F> {
        match self.text(path, false)? {
            Some(text) if !text.is_empty() => Err(Stop::CannotTell(place.to_string())),
            _ => Ok(()),
        }
    }

    /// Reads the files of `/etc/profile.d`. The language of the login decides their order, so two
    /// files that set one value in different ways give no value. The same holds for an alias in one file
    /// and a file of a package in another one, in either order.
    fn folder(&mut self, run_parts: bool, place: &str) -> Read<(), F> {
        let mut names = self.names()?.to_vec();
        if run_parts {
            names.retain(|name| run_parts_name(name));
        }
        self.in_folder = true;
        self.package_in_folder = false;
        let start = self.changes.len();
        let mut ends = Vec::new();
        for name in names {
            self.follow(&format!("{PROFILE_D}{name}"), false, place)?;
            ends.push(self.changes.len());
        }
        self.in_folder = false;

        let tmout = |changes: &[Change]| -> Vec<Set> {
            let sets = changes.iter().map(|change| change.set);
            sets.filter(|set| !matches!(set, Set::Umask(_))).collect()
        };
        let mut from = start;
        let (mut umask, mut limit) = (None, Vec::new());
        for end in ends {
            let own = &self.changes[from..end];
            let (own_umask, own_limit) = (last_umask(own), tmout(own));
            let differ = (umask.is_some() && own_umask.is_some() && umask != own_umask)
                || (!limit.is_empty() && !own_limit.is_empty() && limit != own_limit);
            if let Some(last) = own.last().filter(|_| differ) {
                return Err(Stop::CannotTell(last.place.clone()));
            }
            umask = umask.or(own_umask);
            if limit.is_empty() {
                limit = own_limit;
            }
            from = end;
        }
        Ok(())
    }

    /// Reads the file of a source command, `only_regular` after a test with `-f`.
    fn follow(&mut self, path: &str, only_regular: bool, place: &str) -> Read<(), F> {
        self.followed += 1;
        let known = match path.strip_prefix(PROFILE_D) {
            Some(name) => plain_name(name) && name.ends_with(".sh") && !name.starts_with('.'),
            None => FOLLOWED.contains(&path) || self.files.system_bashrc() == Some(path),
        };
        if !known || self.followed > MAX_FILES {
            return Err(Stop::CannotTell(place.to_string()));
        }
        match self.text(path, only_regular)? {
            Some(text) => self.script(path, &text),
            None => Ok(()),
        }
    }

    fn act(&mut self, action: Action, place: &str) -> Read<(), F> {
        match action {
            Action::Nothing => {}
            Action::Path => self.path_changed = true,
            Action::Alias if self.in_folder && self.package_in_folder => {
                return Err(Stop::CannotTell(place.to_string()));
            }
            Action::Alias => self.aliased = true,
            Action::Copy => self.any_size = true,
            Action::Source(path) => self.follow(&path, false, place)?,
            // bash stops reading the login files at a change of a read-only variable.
            Action::Set(Set::Tmout(_)) if self.readonly => {
                return Err(Stop::CannotTell(place.to_string()));
            }
            Action::Set(set) => {
                self.readonly |= set == Set::Readonly;
                self.changes.push(Change {
                    set,
                    place: place.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// How many lines the shipped command at the start of the lines has. Without one, how many lines
/// at the start are those of a shipped command.
fn form(lines: &[Line]) -> Result<usize, usize> {
    let mut known = 0;
    for form in SHIPPED.iter() {
        let same = form.iter().zip(lines).take_while(|(a, b)| **a == b.text);
        let same = same.count();
        if same == form.len() {
            return Ok(same);
        }
        known = known.max(same);
    }
    Err(known)
}

/// How many lines `[ -f <file> ] && . <file>`, or the same with `if`, has, the file, and whether the
/// test is `-f`. Only a space and a tab separate words, as in bash. Any other blank is a part of a
/// word there, so a line with one is not on the list.
fn guarded_source(lines: &[Line], bashrc: Option<&str>) -> Option<(usize, String, bool)> {
    let mut words: Vec<&str> = Vec::new();
    for (i, line) in lines.iter().take(5).enumerate() {
        if !line.text.bytes().all(|c| matches!(c, b'\t' | b' '..=b'~')) {
            return None;
        }
        for part in line.text.split_inclusive(';') {
            let part_words = part.trim_end_matches(';').split([' ', '\t']);
            words.extend(part_words.filter(|word| !word.is_empty()));
            if part.ends_with(';') {
                words.push(";");
            }
        }
        let (open, test, file, close, source, again) = match words[..] {
            [open, test, file, close, "&&", source, again]
            | [
                "if",
                open,
                test,
                file,
                close,
                ";" | "\n",
                "then",
                source,
                again,
                ";" | "\n",
                "fi",
            ] => (open, test, file, close, source, again),
            _ => {
                // The end of a line ends a command, but not after `then` or a semicolon.
                if !matches!(words.last(), Some(&("then" | ";"))) {
                    words.push("\n");
                }
                continue;
            }
        };
        let path = followed_path(file, bashrc)?;
        let same = matches!((open, close), ("[", "]") | ("[[", "]]"))
            && matches!(test, "-e" | "-f" | "-r" | "-s")
            && matches!(source, "." | "source")
            && followed_path(again, bashrc)? == path;
        return same.then_some((i + 1, path, test == "-f"));
    }
    None
}

/// The file that a word of a source command names, when it can be followed. `bashrc` is
/// [`LoginFiles::system_bashrc`].
fn followed_path(source: &str, bashrc: Option<&str>) -> Option<String> {
    let quoted = source
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let plain = quoted.unwrap_or(source);
    let home = ["$HOME/", "${HOME}/"]
        .iter()
        .find_map(|start| plain.strip_prefix(start))
        .or_else(|| source.strip_prefix("~/"));
    let path = home.map_or(plain.to_string(), |rest| format!("/root/{rest}"));
    let known = FOLLOWED.contains(&path.as_str())
        || bashrc == Some(path.as_str())
        || path.starts_with(PROFILE_D);
    known.then_some(path)
}

/// Whether `run-parts`, with the pattern of Debian's `/etc/profile`, lists the file:
/// `^[a-zA-Z0-9_][a-zA-Z0-9._-]*\.sh$`.
fn run_parts_name(name: &str) -> bool {
    name.len() > ".sh".len()
        && name.ends_with(".sh")
        && plain_name(name)
        && !name.starts_with(['.', '-'])
}

/// Whether every supported version of bash-completion skips a file of this name. A name that only
/// some versions skip does not count.
fn skipped_completion(name: &str) -> bool {
    const ENDS: [&str; 8] = [
        "~", ".bak", ".orig", ".rej", ".swp", ".rpmorig", ".rpmnew", ".rpmsave",
    ];
    name.starts_with('.')
        || name.starts_with("Makefile")
        || name.len() > 1 && name.starts_with('#') && name.ends_with('#')
        || name.contains(".dpkg-")
        || ENDS.iter().any(|end| name.ends_with(end))
}

/// Whether the name has no character that a shell or a terminal can read in another way.
fn plain_name(name: &str) -> bool {
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-');
    !name.is_empty() && name.bytes().all(plain)
}

/// What one command of a plain line does.
enum Action {
    Nothing,
    Set(Set),
    /// A folder comes before those of `PATH`.
    Path,
    Alias,
    /// A value that copies the one of a variable or the home folder of a named account.
    Copy,
    Source(String),
}

/// A word of a plain line.
#[derive(Default)]
struct Word {
    /// As written.
    source: String,
    /// Without its quotes.
    text: String,
    /// The word holds the value of a variable or a home folder.
    computed: bool,
    /// The variables whose values it holds, and a `~` for each home folder of a named account.
    uses: Vec<String>,
}

/// The commands of a line that has only plain words, quotes and values such as `$NAME`, with `;`
/// between two commands. `None` for any other line.
fn commands(line: &str) -> Option<Vec<Vec<Word>>> {
    let mut commands: Vec<Vec<Word>> = vec![Vec::new()];
    let mut word: Option<Word> = None;
    let mut quoted = false;
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        if !quoted && matches!(c, ' ' | '\t' | ';') {
            commands.last_mut()?.extend(word.take());
            if c == ';' {
                if commands.last()?.is_empty() {
                    return None;
                }
                commands.push(Vec::new());
            }
            rest = after;
            continue;
        }
        if c == '#' && !quoted && word.is_none() {
            break;
        }
        let current = word.get_or_insert_default();
        let mut length = c.len_utf8();
        match c {
            '"' => quoted = !quoted,
            '\'' if !quoted => {
                let text = &after[..after.find('\'')?];
                if text.contains(char::is_control) {
                    return None;
                }
                current.text.push_str(text);
                length += text.len() + 1;
            }
            '$' => {
                let braces = after.starts_with('{');
                let name = after.strip_prefix('{').unwrap_or(after);
                let end = name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                let name = &name[..end.unwrap_or(name.len())];
                if !is_name(name) || (braces && !after[1 + name.len()..].starts_with('}')) {
                    return None;
                }
                current.computed = true;
                current.uses.push(name.to_string());
                length += name.len() + 2 * usize::from(braces);
            }
            '\\' | '`' => return None,
            '~' if !quoted => {
                current.computed = true;
                // Only a `~` at the end or before one of these is `/root`.
                if !after.is_empty() && !after.starts_with(['/', ':', ' ', '\t', ';']) {
                    current.uses.push("~".to_string());
                }
            }
            _ if quoted && !c.is_control() => current.text.push(c),
            _ if c.is_ascii_alphanumeric() || "_./-+=:,%@".contains(c) => current.text.push(c),
            _ => return None,
        }
        current.source.push_str(&rest[..length]);
        rest = &rest[length..];
    }
    if quoted {
        return None;
    }
    commands.last_mut()?.extend(word);
    if commands.last()?.is_empty() {
        commands.pop();
    }
    Some(commands)
}

/// What the commands of a line do. `None` when one of them is not on the list.
fn plain_line(line: &str, bashrc: Option<&str>) -> Option<Vec<Action>> {
    let mut actions = Vec::new();
    for command in commands(line)? {
        let (name, arguments) = command.split_first()?;
        match name.source.as_str() {
            name if HARMLESS.contains(&name) => {}
            "umask" => match arguments {
                [] => {}
                [mode] if mode.source == "-S" => {}
                [mode] => actions.push(Action::Set(Set::Umask(umask(mode)?))),
                _ => return None,
            },
            "." | "source" => match arguments {
                [file] => actions.push(Action::Source(followed_path(&file.source, bashrc)?)),
                _ => return None,
            },
            "alias" if !arguments.is_empty() => {
                for argument in arguments {
                    let (name, _) = argument.source.split_once('=')?;
                    if argument.computed || !free_alias(name) {
                        return None;
                    }
                }
                actions.push(Action::Alias);
            }
            "unset" if !arguments.is_empty() => {
                for argument in arguments {
                    actions.push(match argument.source.as_str() {
                        "TMOUT" => Action::Set(Set::Tmout(None)),
                        name if VARIABLES.contains(&name) => Action::Nothing,
                        _ => return None,
                    });
                }
            }
            command @ ("export" | "readonly" | "declare" | "typeset") => {
                let declares = matches!(command, "declare" | "typeset");
                let is_option = |word: &&Word| declares && word.source.starts_with('-');
                let options = arguments.iter().take_while(is_option).count();
                let (options, names) = arguments.split_at(options);
                let known =
                    |word: &Word| matches!(word.source.as_str(), "-r" | "-x" | "-rx" | "-xr");
                if names.is_empty() || !options.iter().all(known) {
                    return None;
                }
                let readonly =
                    command == "readonly" || options.iter().any(|word| word.source.contains('r'));
                for name in names {
                    declare(name, readonly, &mut actions)?;
                }
            }
            _ => {
                for assignment in &command {
                    if !assignment.source.contains('=') {
                        return None;
                    }
                    declare(assignment, false, &mut actions)?;
                }
            }
        }
    }
    Some(actions)
}

/// Adds what an assignment or the name alone does, and whether it makes the variable read-only.
fn declare(argument: &Word, readonly: bool, actions: &mut Vec<Action>) -> Option<()> {
    let (name, value) = match argument.source.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (argument.source.as_str(), None),
    };
    match name {
        "TMOUT" => {
            if value.is_some() {
                let seconds = argument.text.strip_prefix("TMOUT=")?;
                if argument.computed || !all_digits(seconds) {
                    return None;
                }
                let seconds = i32::try_from(decimal(seconds)).ok()?;
                let seconds = u32::try_from(seconds).ok()?;
                actions.push(Action::Set(Set::Tmout(Some(seconds))));
            }
            if readonly {
                actions.push(Action::Set(Set::Readonly));
            }
        }
        // A later change of another read-only variable ends the login files.
        _ if readonly => return None,
        "PATH" => {
            let value = value.map(|value| value.trim_start_matches('"'));
            let starts = ["$PATH:", "${PATH}:"];
            if value.is_some_and(|value| !starts.iter().any(|start| value.starts_with(start))) {
                actions.push(Action::Path);
            }
        }
        name if VARIABLES.contains(&name) => {}
        _ => return None,
    }
    // Each line can add its own text to PATH once. Any other copy can grow without end.
    let copies = argument.uses.iter().filter(|used| *used != "HOME").count();
    if copies > usize::from(name == "PATH") {
        actions.push(Action::Copy);
    }
    Some(())
}

/// The bits of a plain octal mode.
fn umask(mode: &Word) -> Option<u32> {
    let octal = (1..=4).contains(&mode.text.len())
        && mode.text.bytes().all(|c| matches!(c, b'0'..=b'7'))
        && !mode.computed;
    let bits = u32::from_str_radix(&mode.text, 8).ok().filter(|_| octal)?;
    (bits <= 0o777).then_some(bits)
}

fn is_name(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The lines of each shipped command.
static SHIPPED: LazyLock<Vec<Vec<&str>>> = LazyLock::new(|| {
    let forms = FORMS.trim_end().split("\n\n");
    forms.map(|form| form.lines().collect()).collect()
});

/// The digests of [`COMPLETION_FILES`].
static SHIPPED_COMPLETION: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
    let words = COMPLETION_FILES.lines().map(str::split_whitespace);
    words.filter_map(|mut words| words.next()).collect()
});

/// The parts of a text between the characters that a name of a variable cannot have.
fn parts(text: &str) -> impl Iterator<Item = &str> {
    let parts = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    parts.filter(|part| !part.is_empty())
}

/// The parts of the words of the shipped commands, apart from their aliases.
static FORM_PARTS: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
    let lines = FORMS.lines().filter(|line| !line.starts_with("alias "));
    lines.flat_map(parts).collect()
});

/// Whether an alias of this name changes no command that the reader knows. One part of the name that
/// is in a shipped command is enough to refuse it, so `run-parts` is no such name.
fn free_alias(name: &str) -> bool {
    let known = HARMLESS.contains(&name) || COMMANDS.contains(&name);
    let shipped = parts(name).any(|part| FORM_PARTS.contains(part));
    plain_name(name) && !name.starts_with(['.', '-']) && !known && !shipped
}
