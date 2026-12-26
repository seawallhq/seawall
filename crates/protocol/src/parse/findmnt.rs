//! `mount`: the output of `findmnt -rn -o ID,PARENT,TARGET,FSTYPE,OPTIONS`, and the mount options that
//! `mount` and `mount_persisted` print.
//!
//! An option can hold a password, such as `password=` of a cifs mount. So an option prints only when
//! it is a word of [`OPTION_FLAGS`], and any other as [`BLANKED`].

use std::collections::BTreeMap;
use std::iter::successors;
use std::path::Path;

use super::pam::BLANKED;
use super::{ParseError, all_digits, fields, lines};

const FORM: ParseError = ParseError("findmnt printed an unexpected form");

/// The value for a folder that is no mount point.
pub const NOT_SEPARATE: &str = "not-separate";

/// The options that print: flags of the kernel, of `mount` and of systemd, none with a value. Sorted.
pub const OPTION_FLAGS: [&str; 60] = [
    "_netdev",
    "acl",
    "async",
    "atime",
    "auto",
    "bind",
    "defaults",
    "dev",
    "diratime",
    "direct",
    "dirsync",
    "discard",
    "exec",
    "group",
    "inode32",
    "inode64",
    "iversion",
    "lazytime",
    "loud",
    "mand",
    "noacl",
    "noatime",
    "noauto",
    "nodev",
    "nodiratime",
    "nodiscard",
    "noexec",
    "nofail",
    "noiversion",
    "nolazytime",
    "nomand",
    "norelatime",
    "nostrictatime",
    "nosuid",
    "noswap",
    "nosymfollow",
    "nouser",
    "nouser_xattr",
    "owner",
    "rbind",
    "relatime",
    "remount",
    "ro",
    "rw",
    "seclabel",
    "silent",
    "strictatime",
    "suid",
    "symfollow",
    "sync",
    "user",
    "user_xattr",
    "users",
    "utf8",
    "x-initrd.mount",
    "x-systemd.automount",
    "x-systemd.growfs",
    "x-systemd.makefs",
    "x-systemd.mount",
    "x-systemd.rw-only",
];

/// The flags of which the later one of a pair wins.
const PAIRS: [[&str; 2]; 3] = [["nodev", "dev"], ["nosuid", "suid"], ["noexec", "exec"]];

/// A line of findmnt without its first column, the id of the mount.
struct Mount<'a> {
    /// The id of the mount that this one is mounted on.
    parent: &'a str,
    target: &'a str,
    kind: &'a str,
    options: &'a str,
}

/// The value of `mount` for the folder `path`: `not-separate`, or `<file system type> <options>`.
///
/// findmnt also lists the mounts that a later one hides, and the order of its lines does not show
/// which, because `mount --move` keeps the place of a mount. So the walk goes from the root to the
/// folder as the kernel does, and takes at each folder the mount whose parent it stands on. A mount
/// on `/` itself changes nothing for a process that has its root below it, so it does not count.
pub fn mount(findmnt: &str, path: &str) -> Result<String, ParseError> {
    let mounts = mounts(findmnt)?;
    let mut roots = mounts
        .iter()
        .filter(|(_, m)| !mounts.contains_key(m.parent));
    let (Some((mut id, mut top)), None) = (roots.next(), roots.next()) else {
        return Err(FORM);
    };
    // Without the second check, a loop beside the root would be left out in silence.
    let has_loop = |m| successors(Some(m), |m: &&Mount| mounts.get(m.parent)).nth(mounts.len());
    if top.target != "/" || mounts.values().any(|m| has_loop(m).is_some()) {
        return Err(FORM);
    }
    let mut folders: Vec<&Path> = Path::new(path).ancestors().collect();
    folders.pop();
    for folder in folders.into_iter().rev() {
        loop {
            let mut on_top = mounts
                .iter()
                .filter(|(_, m)| m.parent == *id && Path::new(m.target) == folder);
            match (on_top.next(), on_top.next()) {
                (None, _) => break,
                (Some(next), None) => (id, top) = next,
                // The kernel puts the second one on the first one.
                _ => return Err(FORM),
            }
        }
    }
    if top.target != path {
        return Ok(NOT_SEPARATE.to_string());
    }
    let (kind, options) = (top.kind, top.options);
    let kind = if is_type(kind) { kind } else { BLANKED };
    Ok(format!("{kind} {}", print_options(options)))
}

/// The mounts of the listing by their id.
fn mounts(findmnt: &str) -> Result<BTreeMap<&str, Mount<'_>>, ParseError> {
    let mut mounts = BTreeMap::new();
    for line in lines(findmnt) {
        // findmnt writes a blank inside a column as `\x20`.
        let [id, parent, target, kind, options] = fields(line)[..] else {
            return Err(FORM);
        };
        let mount = Mount {
            parent,
            target,
            kind,
            options,
        };
        if !all_digits(id) || !all_digits(parent) || mounts.insert(id, mount).is_some() {
            return Err(FORM);
        }
    }
    Ok(mounts)
}

/// The options as the facts print them, joined by commas: [`BLANKED`] for each option that is no word
/// of [`OPTION_FLAGS`], and without a flag that a later opposite one cancels. `defaults` for none.
pub fn print_options(options: &str) -> String {
    let mut printed: Vec<&str> = Vec::new();
    for option in split_options(options) {
        let Some(flag) = OPTION_FLAGS.iter().find(|flag| **flag == option) else {
            printed.push(BLANKED);
            continue;
        };
        if let Some(pair) = PAIRS.iter().find(|pair| pair.contains(flag)) {
            printed.retain(|earlier| !pair.contains(earlier));
        }
        printed.push(flag);
    }
    if printed.is_empty() {
        return "defaults".to_string();
    }
    printed.join(",")
}

/// The options of a list. A comma between double quotes is a part of its option.
fn split_options(options: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    options
        .split(move |c| {
            quoted ^= c == '"';
            c == ',' && !quoted
        })
        .map(str::trim)
        .filter(|option| !option.is_empty())
}

/// Whether the text is options as [`print_options`] prints them.
pub(crate) fn valid_options(text: &str) -> bool {
    text.split(',')
        .all(|word| word == BLANKED || OPTION_FLAGS.contains(&word))
}

/// Whether the word is a file system type as `mount` prints it.
pub(crate) fn valid_type(word: &str) -> bool {
    word == BLANKED || is_type(word)
}

/// The form of a file system type: `^[a-z0-9][a-z0-9._-]{0,63}$`. The program that mounts a `fuse`
/// file system chooses a part of the type, so another form is not printed.
fn is_type(word: &str) -> bool {
    let first = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let b = word.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(first)
        && b.iter().all(|c| first(c) || b"._-".contains(c))
}
