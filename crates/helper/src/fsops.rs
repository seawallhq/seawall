//! The file access of the read side: the only place where the helper opens, reads or lists a
//! file. Files are opened and `stat`ed through `rustix` (docs/designs/check_library.md, "The
//! Rust helper", "Code rules"). Reads of an open descriptor go through `std::fs::File`, and
//! folders are listed with `std::fs::read_dir`.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags};

/// Why a file cannot be read.
#[derive(Debug)]
pub enum FsError {
    /// A system call failed.
    Io(io::Error),
    /// The path is not a regular file.
    NotRegular,
    /// The path is not a directory.
    NotDirectory,
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::NotRegular => f.write_str("not a regular file"),
            Self::NotDirectory => f.write_str("not a directory"),
        }
    }
}

impl std::error::Error for FsError {}

impl From<io::Error> for FsError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rustix::io::Errno> for FsError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}

/// The flags of every open: read only, not inherited, and no wait on a FIFO or a device.
fn read_flags() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK
}

/// Fails unless the open file is a regular file.
fn regular(fd: &OwnedFd) -> Result<(), FsError> {
    let stat = rustix::fs::fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(())
    } else {
        Err(FsError::NotRegular)
    }
}

/// The text of a configuration file: `/etc/os-release`, `/etc/ssh/sshd_config` and each file
/// that its `Include` lines reach. Links are followed, as the shell's `[ -f ] && [ -r ]` and
/// `awk` and as `sshd` follow them: `/etc/os-release` is a link to `/usr/lib/os-release`. Anything
/// but a regular file after the links is refused. Each invalid UTF-8 byte becomes U+FFFD.
pub fn read_config(path: &Path) -> Result<String, FsError> {
    let fd = rustix::fs::open(path, read_flags(), Mode::empty())?;
    regular(&fd)?;
    let mut bytes = Vec::new();
    File::from(fd).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Opens a regular file for reading without following any link on its path: `openat2` with
/// `RESOLVE_NO_SYMLINKS`, then `fstat`. `helper_checksum` hashes the file that this opens.
pub fn open_no_follow(path: &Path) -> Result<OwnedFd, FsError> {
    let fd = rustix::fs::openat2(
        CWD,
        path,
        read_flags(),
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    regular(&fd)?;
    Ok(fd)
}

/// Whether the path exists, or is a link to nothing: the shell's `[ -e ] || [ -L ]`.
pub fn exists_or_link(path: &Path) -> bool {
    rustix::fs::lstat(path).is_ok()
}

/// Whether the path is a directory after links: the shell's `[ -d ]`.
fn is_dir(path: &Path) -> bool {
    rustix::fs::stat(path).is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::Directory)
}

/// The entries of the folder `dir` for `pending`: an absent folder (`[ -e ] || [ -L ]` false)
/// has none, a path that is not a directory after links is refused, and else the names that do not
/// start with `.` and are directories after links (`[ -d ]`). A folder whose entries cannot be
/// read has none, as the shell's glob of it matches nothing. An entry whose name is not UTF-8 is
/// skipped: no plan id has such a name.
pub fn plan_dirs(dir: &Path) -> Result<Vec<String>, FsError> {
    if !exists_or_link(dir) {
        return Ok(Vec::new());
    }
    if !is_dir(dir) {
        return Err(FsError::NotDirectory);
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') || !is_dir(&dir.join(name)) {
            continue;
        }
        names.push(name.to_string());
    }
    Ok(names)
}

/// The pathname expansion of `for ssh_file in $ssh_pattern` under `LC_ALL=C`. Per path
/// component: `*`, `?` and bracket expressions (`[...]`, `[!...]`, ranges), a leading `.`
/// matched only by a literal `.`, the matches in byte order. A `[` with no closing `]` matches
/// itself, as in dash. A backslash and a `[[:class:]]` form match only literally, where dash reads
/// them as an escape and a class. A pattern that matches nothing gives the pattern itself, as the
/// shell does, and the caller skips a path that does not exist.
pub fn glob(pattern: &str) -> Vec<PathBuf> {
    let bytes = pattern.as_bytes();
    if !has_meta(bytes) {
        return vec![PathBuf::from(pattern)];
    }
    let (start, rest): (Vec<u8>, &[u8]) = match bytes.strip_prefix(b"/") {
        Some(rest) => (b"/".to_vec(), rest),
        None => (Vec::new(), bytes),
    };
    let components: Vec<&[u8]> = rest.split(|&c| c == b'/').collect();
    let mut found = Vec::new();
    expand(start, &components, &mut found);
    if found.is_empty() {
        return vec![PathBuf::from(pattern)];
    }
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|p| PathBuf::from(OsStr::from_bytes(&p)))
        .collect()
}

/// Whether a pattern holds `*`, `?` or `[`.
fn has_meta(p: &[u8]) -> bool {
    p.iter().any(|c| matches!(c, b'*' | b'?' | b'['))
}

/// Expands the components after `prefix`, which is empty or ends in `/`, into `found`.
fn expand(mut prefix: Vec<u8>, components: &[&[u8]], found: &mut Vec<Vec<u8>>) {
    // Literal components before the first one with a metacharacter are copied, as in dash.
    let Some(meta) = components.iter().position(|c| has_meta(c)) else {
        // The rest is literal: the path counts when it exists, or is a link (lstat).
        let mut path = prefix;
        path.extend_from_slice(&components.join(&b'/'));
        if exists_or_link(Path::new(OsStr::from_bytes(&path))) {
            found.push(path);
        }
        return;
    };
    for literal in &components[..meta] {
        prefix.extend_from_slice(literal);
        prefix.push(b'/');
    }
    let component = components[meta];
    let after = &components[meta + 1..];
    let dir = if prefix.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(OsStr::from_bytes(&prefix))
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut names: Vec<Vec<u8>> = entries
        .flatten()
        .map(|e| e.file_name().as_bytes().to_vec())
        .collect();
    // readdir also gives . and .., which a pattern with a leading literal . can match.
    names.push(b".".to_vec());
    names.push(b"..".to_vec());
    for name in names {
        if name.first() == Some(&b'.') && component.first() != Some(&b'.') {
            continue;
        }
        if !matches(component, &name) {
            continue;
        }
        let mut path = prefix.clone();
        path.extend_from_slice(&name);
        if after.is_empty() {
            found.push(path);
        } else {
            path.push(b'/');
            expand(path, after, found);
        }
    }
}

/// Whether `name` matches the pattern component `p`, byte by byte.
fn matches(p: &[u8], name: &[u8]) -> bool {
    match p.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| matches(rest, &name[i..])),
        Some((b'?', rest)) => !name.is_empty() && matches(rest, &name[1..]),
        Some((b'[', rest)) => match bracket(rest) {
            Some((set, after)) => name
                .split_first()
                .is_some_and(|(&c, tail)| set.contains(c) && matches(after, tail)),
            // An unterminated [ matches itself.
            None => name.first() == Some(&b'[') && matches(rest, &name[1..]),
        },
        Some((&c, rest)) => name.first() == Some(&c) && matches(rest, &name[1..]),
    }
}

/// A bracket expression: its set and the pattern after its `]`.
struct Set {
    invert: bool,
    items: Vec<(u8, u8)>,
}

impl Set {
    fn contains(&self, c: u8) -> bool {
        self.items.iter().any(|&(lo, hi)| lo <= c && c <= hi) != self.invert
    }
}

/// Reads a bracket expression after its `[`. A `]` right after `[` or `[!` is a member. `None`
/// when no `]` closes it.
fn bracket(p: &[u8]) -> Option<(Set, &[u8])> {
    let (invert, mut i) = if p.first() == Some(&b'!') {
        (true, 1)
    } else {
        (false, 0)
    };
    let mut items = Vec::new();
    let mut first = true;
    loop {
        let c = *p.get(i)?;
        if c == b']' && !first {
            return Some((Set { invert, items }, &p[i + 1..]));
        }
        first = false;
        if p.get(i + 1) == Some(&b'-') && p.get(i + 2).is_some_and(|&e| e != b']') {
            items.push((c, p[i + 2]));
            i += 3;
        } else {
            items.push((c, c));
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A fresh folder under the system's temporary folder, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            // A link on the path of the temporary folder would make `openat2` refuse every
            // file under it, so the folder is resolved first.
            let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "seawall-helper-fsops-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }

        fn glob(&self, pattern: &str) -> Vec<String> {
            let base = self.0.to_str().unwrap();
            glob(&format!("{base}/{pattern}"))
                .into_iter()
                .map(|p| {
                    let p = p.to_str().unwrap().to_string();
                    p.strip_prefix(&format!("{base}/"))
                        .map_or(p.clone(), str::to_string)
                })
                .collect()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn glob_matches_as_the_shell_does() {
        let s = Scratch::new("glob");
        for name in [
            "a.conf",
            "b.conf",
            "B.conf",
            "c.txt",
            ".hidden.conf",
            "[abc",
            "x\\y",
            "_1",
        ] {
            s.file(name, "");
        }
        std::fs::create_dir(s.0.join("d")).unwrap();
        s.file("d/in.conf", "");
        assert_eq!(s.glob("*.conf"), ["B.conf", "a.conf", "b.conf"]);
        assert_eq!(s.glob("?.conf"), ["B.conf", "a.conf", "b.conf"]);
        assert_eq!(s.glob("[ab].conf"), ["a.conf", "b.conf"]);
        assert_eq!(s.glob("[!ab].conf"), ["B.conf"]);
        assert_eq!(s.glob("[a-c].*"), ["a.conf", "b.conf", "c.txt"]);
        assert_eq!(s.glob("[]a].conf"), ["a.conf"]);
        assert_eq!(s.glob(".*.conf"), [".hidden.conf"]);
        assert_eq!(s.glob("*/*.conf"), ["d/in.conf"]);
        assert_eq!(s.glob("d/*"), ["d/in.conf"]);
        assert_eq!(
            s.glob("*"),
            [
                "B.conf", "[abc", "_1", "a.conf", "b.conf", "c.txt", "d", "x\\y"
            ]
        );
        // An unterminated bracket matches itself.
        assert_eq!(s.glob("[abc"), ["[abc"]);
        assert_eq!(s.glob("[ab*"), ["[abc"]);
        // A backslash and a class match only literally (accepted change).
        assert_eq!(s.glob("x\\*"), ["x\\y"]);
        assert_eq!(s.glob("[[:alpha:]].conf"), ["[[:alpha:]].conf"]);
        // No match: the pattern itself.
        assert_eq!(s.glob("*.none"), ["*.none"]);
        assert_eq!(s.glob("nodir/*.conf"), ["nodir/*.conf"]);
        // No metacharacter: the pattern itself, whether it exists or not.
        assert_eq!(s.glob("missing.conf"), ["missing.conf"]);
    }

    /// `[[:alpha:]]` is the set `[:alph` followed by `]`, where dash reads a class.
    #[test]
    fn glob_reads_a_class_as_a_plain_set() {
        let s = Scratch::new("class");
        s.file("a].conf", "");
        s.file("a.conf", "");
        assert_eq!(s.glob("[[:alpha:]].conf"), ["a].conf"]);
    }

    #[test]
    fn glob_keeps_a_dangling_link() {
        let s = Scratch::new("dangling");
        symlink(s.0.join("nothing"), s.0.join("z.conf")).unwrap();
        assert_eq!(s.glob("*.conf"), ["z.conf"]);
        assert!(exists_or_link(&s.0.join("z.conf")));
        assert!(!exists_or_link(&s.0.join("nothing")));
        assert!(read_config(&s.0.join("z.conf")).is_err());
    }

    #[test]
    fn read_config_follows_links_and_wants_a_regular_file() {
        let s = Scratch::new("read");
        let target = s.0.join("target");
        std::fs::write(&target, b"ID=debian\n\xff").unwrap();
        symlink(&target, s.0.join("link")).unwrap();
        assert_eq!(
            read_config(&s.0.join("link")).unwrap(),
            "ID=debian\n\u{FFFD}"
        );
        assert!(matches!(read_config(&s.0), Err(FsError::NotRegular)));
        assert!(matches!(
            read_config(&s.0.join("absent")),
            Err(FsError::Io(_))
        ));
    }

    #[test]
    fn open_no_follow_refuses_a_link_and_a_folder() {
        let s = Scratch::new("nofollow");
        let target = s.file("helper", "bytes");
        symlink(&target, s.0.join("link")).unwrap();
        let mut text = String::new();
        File::from(open_no_follow(&target).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "bytes");
        assert!(open_no_follow(&s.0.join("link")).is_err());
        assert!(matches!(open_no_follow(&s.0), Err(FsError::NotRegular)));
        // A link on a folder of the path is refused too.
        symlink(&s.0, s.0.join("dirlink")).unwrap();
        assert!(open_no_follow(&s.0.join("dirlink/helper")).is_err());
    }

    #[test]
    fn plan_dirs_lists_the_folders() {
        let s = Scratch::new("plans");
        let state = s.0.join("state");
        assert!(plan_dirs(&state).unwrap().is_empty());
        let file = s.file("file", "");
        assert!(matches!(plan_dirs(&file), Err(FsError::NotDirectory)));
        symlink(s.0.join("nothing"), s.0.join("dangling")).unwrap();
        assert!(matches!(
            plan_dirs(&s.0.join("dangling")),
            Err(FsError::NotDirectory)
        ));
        std::fs::create_dir(&state).unwrap();
        for dir in ["p1", ".hidden", "A_1"] {
            std::fs::create_dir(state.join(dir)).unwrap();
        }
        std::fs::write(state.join("plain"), "").unwrap();
        std::fs::create_dir(s.0.join("elsewhere")).unwrap();
        symlink(s.0.join("elsewhere"), state.join("linked")).unwrap();
        let mut names = plan_dirs(&state).unwrap();
        names.sort();
        assert_eq!(names, ["A_1", "linked", "p1"]);
        symlink(&state, s.0.join("state-link")).unwrap();
        assert_eq!(plan_dirs(&s.0.join("state-link")).unwrap().len(), 3);
    }
}
