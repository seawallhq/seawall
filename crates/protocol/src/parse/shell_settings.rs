//! `shells`, `root_path` and `shell_settings`: the files that set up a login shell, and `UID_MIN`
//! for `accounts`.
//!
//! `shell_settings` is a static read of what an interactive login bash of root reads. Nothing is
//! run. [`read_script`] turns the text of one file into its [`Step`]s: each umask, each change of
//! `TMOUT`, and each command that can source another file. [`shell_settings`] puts the steps of
//! the sourced files at their source points, because a line after that point wins.

use super::{FileMeta, ParseError, all_digits, decimal, id, is_space, word};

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

/// The value of `root_path`: one line per folder of [`root_folders`]. `stat` gives a folder
/// after links, or `None` when the path is absent. `parent` then gives the nearest folder that
/// exists, where a user who can write to it can make the absent one. Both are called only with a
/// path that starts with `/`. `owner` and `group` give the names of a UID and a GID.
pub fn root_path_value<E>(
    folders: &[String],
    mut stat: impl FnMut(&str) -> Result<Option<FileMeta>, E>,
    mut parent: impl FnMut(&str) -> Result<FileMeta, E>,
    owner: impl Fn(u32) -> String,
    group: impl Fn(u32) -> String,
) -> Result<String, E> {
    let mut lines = Vec::with_capacity(folders.len());
    for folder in folders {
        let rest = if !folder.starts_with('/') {
            "relative - - -".to_string()
        } else {
            let (kind, meta) = match stat(folder)? {
                Some(meta) => (meta.kind, meta),
                None => ("absent", parent(folder)?),
            };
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

// --- shell_settings ------------------------------------------------------------------------------

/// The value of a umask or of `TMOUT` as a file gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// The bits of a umask, or the seconds of `TMOUT`.
    Number(u32),
    /// A value that the static read does not know: symbolic, computed or not a number.
    Other,
}

/// What one command of a file does to the settings, or which files it can source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `umask` with a mode.
    Umask(Setting),
    /// An assignment of `TMOUT`.
    Tmout(Setting),
    /// `unset TMOUT`.
    TmoutUnset,
    /// `TMOUT` becomes read-only, so every later change fails.
    TmoutReadonly,
    /// `.` or `source`, with its arguments as written.
    Source(String),
    /// The words of a `for` command, as written.
    For(String),
}

/// The files of an interactive login bash of root. A missing file is empty.
#[derive(Debug, Clone, Default)]
pub struct LoginFiles {
    /// `/etc/profile`.
    pub profile: String,
    /// `/etc/bash.bashrc`.
    pub bash_bashrc: String,
    /// The name and the text of each `/etc/profile.d/*.sh`, in byte order.
    pub profile_d: Vec<(String, String)>,
    /// The first of root's `.bash_profile`, `.bash_login` and `.profile`.
    pub root_profile: String,
    /// Root's `.bashrc`.
    pub root_bashrc: String,
}

/// Whether `run-parts`, with the pattern of Debian's `/etc/profile`, lists the file:
/// `^[a-zA-Z0-9_][a-zA-Z0-9._-]*\.sh$`.
fn run_parts_name(name: &str) -> bool {
    let first = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    name.strip_suffix(".sh").is_some_and(|stem| {
        stem.bytes().next().is_some_and(first)
            && stem.bytes().all(|c| first(c) || matches!(c, b'.' | b'-'))
    })
}

/// The value of `shell_settings`. The steps of a sourced file go in at each command that sources
/// it. The files are followed one level deep, and a file that no command names is not read.
pub fn shell_settings(files: &LoginFiles) -> String {
    let mut system = Vec::new();
    for step in read_script(&files.profile) {
        match step {
            Step::Source(text) if text.contains("/etc/bash.bashrc") => {
                system.extend(read_script(&files.bash_bashrc));
            }
            Step::For(text) if text.contains("/etc/profile.d") => {
                let run_parts = text.contains("run-parts");
                for (name, script) in &files.profile_d {
                    if !run_parts || run_parts_name(name) {
                        system.extend(read_script(script));
                    }
                }
            }
            step => system.push(step),
        }
    }
    let mut root = Vec::new();
    for step in read_script(&files.root_profile) {
        match step {
            Step::Source(text) if text.contains("/.bashrc") => {
                root.extend(read_script(&files.root_bashrc));
            }
            step => root.push(step),
        }
    }

    let umask = |last: Option<Setting>| match last {
        None => "unset".to_string(),
        Some(Setting::Other) => "other".to_string(),
        Some(Setting::Number(bits)) => format!("{bits:03o}"),
    };
    let last_umask = |steps: &[Step]| {
        steps.iter().rev().find_map(|step| match step {
            Step::Umask(setting) => Some(*setting),
            _ => None,
        })
    };
    let system_umask = last_umask(&system);
    let root_umask = last_umask(&root).or(system_umask);

    let mut tmout = "unset".to_string();
    let mut readonly = "not-readonly";
    for step in &system {
        match step {
            Step::Tmout(Setting::Number(seconds)) => tmout = seconds.to_string(),
            Step::Tmout(Setting::Other) => tmout = "other".to_string(),
            Step::TmoutUnset => tmout = "unset".to_string(),
            Step::TmoutReadonly => {
                readonly = "readonly";
                break;
            }
            Step::Umask(_) | Step::Source(_) | Step::For(_) => {}
        }
    }
    format!(
        "umask_system {} -\numask_root {} -\ntmout {tmout} {readonly}",
        umask(system_umask),
        umask(root_umask)
    )
}

/// What a [`Script`] is inside of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inside {
    /// `"..."`
    Quotes,
    /// `(...)`. `word` when the parenthesis belongs to a word, such as `$(...)` or `a=(...)`.
    Parens { word: bool },
    /// A command between two backquotes.
    Backquotes,
}

/// The reader of one shell file.
struct Script {
    steps: Vec<Step>,
    /// The words of the current command, as written and without its redirections.
    words: Vec<String>,
    /// The current word. `None` between two words.
    word: Option<String>,
    /// The next word is the target of a redirection.
    redirection: bool,
}

/// Reads the text of a shell file into its steps, in order. It counts a command at the start of
/// each simple command, and evaluates no condition, function or here-document: an assignment
/// there counts as made. Comments, quoted text, and commands in parentheses or backquotes do not
/// count. When a quote, a parenthesis or a backquote is still open at the end, the rest of the
/// file was not read, so both settings end as [`Setting::Other`].
pub fn read_script(text: &str) -> Vec<Step> {
    let mut script = Script {
        steps: Vec::new(),
        words: Vec::new(),
        word: None,
        redirection: false,
    };
    let mut inside: Vec<Inside> = Vec::new();
    let mut open_quote = false;
    let mut previous = '\n';
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let before = previous;
        previous = c;
        let top = inside.last().copied();
        let quoted = top == Some(Inside::Quotes);
        match c {
            '\\' => {
                // A backslash quotes the next character, and joins two lines.
                match chars.next() {
                    Some('\n') => {
                        previous = before;
                        continue;
                    }
                    next => {
                        script.push(c);
                        next.into_iter().for_each(|next| script.push(next));
                        previous = 'x';
                    }
                }
            }
            '\'' if !quoted => {
                script.push(c);
                open_quote = true;
                while let Some(next) = chars.next() {
                    script.push(next);
                    if next == '\'' {
                        open_quote = false;
                        break;
                    }
                    // Only $'...' has escapes.
                    if next == '\\' && before == '$' {
                        chars.next().into_iter().for_each(|next| script.push(next));
                    }
                }
            }
            '"' => {
                script.push(c);
                if quoted {
                    inside.pop();
                } else {
                    inside.push(Inside::Quotes);
                }
            }
            '`' => {
                script.push(c);
                if top == Some(Inside::Backquotes) {
                    inside.pop();
                } else if !inside.contains(&Inside::Backquotes) {
                    inside.push(Inside::Backquotes);
                }
            }
            '(' if !quoted || before == '$' => {
                let word = matches!(before, '$' | '<' | '>' | '=');
                script.push(c);
                inside.push(Inside::Parens { word });
            }
            ')' if matches!(top, Some(Inside::Parens { .. })) => {
                script.push(c);
                inside.pop();
                if inside.is_empty() && top == Some(Inside::Parens { word: false }) {
                    // The end of a subshell, of `name()` or of a case pattern.
                    script.end_command();
                } else {
                    // The word goes on, so a `#` right after it is no comment.
                    previous = 'x';
                }
            }
            '#' if !quoted
                && (is_space(before) || matches!(before, ';' | '&' | '|' | '(' | ')')) =>
            {
                // A comment, to the end of the line or of the backquotes around it.
                let end = inside.contains(&Inside::Backquotes);
                while chars
                    .next_if(|&next| next != '\n' && !(end && next == '`'))
                    .is_some()
                {}
            }
            _ if !inside.is_empty() => script.push(c),
            // The end of a case pattern.
            ')' => script.end_command(),
            '<' | '>' => {
                if chars.peek() == Some(&'(') {
                    script.push(c);
                } else {
                    script.redirect();
                    // The rest of the operator, such as >>, >&, >| and <<-.
                    let mut last = c;
                    while let Some(next) = chars.next_if(|&n| {
                        matches!(n, '<' | '>' | '&' | '|') || (n == '-' && last == '<')
                    }) {
                        last = next;
                    }
                    previous = ' ';
                }
            }
            '&' if chars.peek() == Some(&'>') => script.end_word(),
            '\n' | ';' | '&' | '|' => script.end_command(),
            ' ' | '\t' => script.end_word(),
            _ => script.push(c),
        }
    }
    script.end_command();
    if open_quote || !inside.is_empty() {
        script.steps.push(Step::Umask(Setting::Other));
        script.steps.push(Step::Tmout(Setting::Other));
    }
    script.steps
}

impl Script {
    fn push(&mut self, c: char) {
        self.word.get_or_insert_default().push(c);
    }

    fn end_word(&mut self) {
        if let Some(word) = self.word.take()
            && !std::mem::take(&mut self.redirection)
        {
            self.words.push(word);
        }
    }

    /// Starts a redirection. Digits right before the operator are a descriptor and no word.
    fn redirect(&mut self) {
        if self.word.as_deref().is_some_and(all_digits) {
            self.word = None;
        }
        self.end_word();
        self.redirection = true;
    }

    fn end_command(&mut self) {
        self.end_word();
        self.redirection = false;
        let words = std::mem::take(&mut self.words);
        command(&words, &mut self.steps);
    }
}

/// The reserved words after which a command starts.
const RESERVED: [&str; 10] = [
    "then", "do", "else", "elif", "if", "while", "until", "{", "!", "time",
];

/// Adds the steps of one simple command.
fn command(words: &[String], steps: &mut Vec<Step>) {
    let mut words = words;
    loop {
        words = match words {
            [first, rest @ ..] if RESERVED.contains(&first.as_str()) => rest,
            // `function name {`
            [first, _, rest @ ..] if first == "function" => rest,
            _ => break,
        };
    }
    let assignments = words
        .iter()
        .take_while(|word| assignment(word).is_some())
        .count();
    let (prefix, mut words) = words.split_at(assignments);
    if words.is_empty() {
        // An assignment before a command holds only for that command.
        steps.extend(prefix.iter().filter_map(|word| tmout(word)));
        return;
    }
    loop {
        words = match words {
            [first, rest @ ..] if plain(first).as_deref() == Some("command") => {
                match rest.first().map(String::as_str) {
                    Some("-p" | "--") => &rest[1..],
                    // `command -v name` only looks the name up.
                    Some(option) if option.starts_with('-') => return,
                    _ => rest,
                }
            }
            [first, rest @ ..] if plain(first).as_deref() == Some("builtin") => rest,
            _ => break,
        };
    }
    let [name, arguments @ ..] = words else {
        return;
    };
    match plain(name).as_deref() {
        Some("umask") => steps.extend(umask(arguments).map(Step::Umask)),
        Some("." | "source") => steps.push(Step::Source(arguments.join(" "))),
        Some("for") => steps.push(Step::For(arguments.join(" "))),
        Some(name @ ("readonly" | "export" | "declare" | "typeset" | "local")) => {
            let (options, names) = options(arguments);
            let has = |letter: char| options.iter().any(|o| o.contains(letter));
            if has('f') || has('F') || has('p') {
                return;
            }
            for word in names {
                let set = tmout(word);
                let named = set.is_some() || plain(word).as_deref() == Some("TMOUT");
                steps.extend(set);
                if named && (name == "readonly" || (name != "export" && has('r'))) {
                    steps.push(Step::TmoutReadonly);
                }
            }
        }
        Some("unset") => {
            let (options, names) = options(arguments);
            if !options.iter().any(|o| o.contains('f'))
                && names.iter().any(|n| plain(n).as_deref() == Some("TMOUT"))
            {
                steps.push(Step::TmoutUnset);
            }
        }
        _ => {}
    }
}

/// The words at the start that are options, such as `-xr`, and the words after them. `--` ends
/// the options.
fn options(words: &[String]) -> (&[String], &[String]) {
    let end = words
        .iter()
        .position(|w| w == "--" || w.len() < 2 || !w.starts_with('-'))
        .unwrap_or(words.len());
    let (options, rest) = words.split_at(end);
    match rest.split_first() {
        Some((first, after)) if first == "--" => (options, after),
        _ => (options, rest),
    }
}

/// The mode that `umask` sets, `None` when it only prints. bash keeps the last nine bits, and
/// refuses a mode over 7777.
fn umask(arguments: &[String]) -> Option<Setting> {
    let (options, modes) = options(arguments);
    let mode = modes.first();
    if options
        .iter()
        .any(|o| !o[1..].bytes().all(|c| matches!(c, b'S' | b'p')))
    {
        return Some(Setting::Other);
    }
    let bits = plain(mode?)
        .filter(|m| !m.is_empty() && m.bytes().all(|c| matches!(c, b'0'..=b'7')))
        .and_then(|m| u32::from_str_radix(&m, 8).ok())
        .filter(|bits| *bits <= 0o7777);
    Some(bits.map_or(Setting::Other, |bits| Setting::Number(bits & 0o777)))
}

/// The variable and the value of an assignment word, such as `A=1`, `A+=1` or `A[0]=1`. The
/// variable keeps what stands between the name and the `=`.
fn assignment(word: &str) -> Option<(&str, &str)> {
    let (variable, value) = word.split_once('=')?;
    let end = variable
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(variable.len());
    let (name, rest) = variable.split_at(end);
    let named = !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit());
    let suffix = rest.strip_suffix('+').unwrap_or(rest);
    let index = suffix.is_empty() || (suffix.starts_with('[') && suffix.ends_with(']'));
    (named && index).then_some((variable, value))
}

/// The step of an assignment of `TMOUT`. bash reads the value as decimal.
fn tmout(word: &str) -> Option<Step> {
    let (variable, value) = assignment(word)?;
    if variable != "TMOUT" {
        // `TMOUT+=` and `TMOUT[0]=` change the variable in a way that is not read.
        return variable
            .strip_prefix("TMOUT")
            .filter(|rest| rest.starts_with(['+', '[']))
            .map(|_| Step::Tmout(Setting::Other));
    }
    let seconds = plain(value)
        .filter(|v| all_digits(v))
        .and_then(|v| i32::try_from(decimal(&v)).ok())
        .and_then(|n| u32::try_from(n).ok());
    Some(Step::Tmout(seconds.map_or(Setting::Other, Setting::Number)))
}

/// The text of a word without its quotes. `None` when the shell computes a part of it, or when a
/// quote of the word stays open.
fn plain(word: &str) -> Option<String> {
    let mut out = String::new();
    let mut quote = None;
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\'' | '"', None) => quote = Some(c),
            (_, Some(q)) if c == q => quote = None,
            (_, Some('\'')) => out.push(c),
            ('$' | '`', _) => return None,
            ('\\', _) => out.push(chars.next()?),
            _ => out.push(c),
        }
    }
    quote.is_none().then_some(out)
}
