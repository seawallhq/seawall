//! Whether `sshd -T` sees every file that the SSH server reads.
//!
//! `sshd` skips an `Include` that it cannot open without a word, and `sshd -T` still exits 0. When the file is
//! behind an automount that is not mounted, a fact would describe another configuration. So the SSH reader
//! and the helper as root look here first. The look reads files and starts no program.

use std::collections::{HashSet, VecDeque};
use std::path::Path;

use protocol::parse::sshd;

use crate::fsops::{self, FsError, Loops};
use crate::mounts::{Mounts, Sight};

/// The main sshd configuration file.
pub(crate) const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

/// Refuses `sshd -T` when `sshd` can open a file behind an automount that is not mounted. Every `Include`,
/// `HostKey` and `HostCertificate` line counts, and no error ends the look early. When a file or a line cannot
/// be read, the look does not know every place. Then an automount with nothing mounted on it is enough.
pub(crate) fn every_file(mounts: &Mounts) -> Result<(), String> {
    every_file_from(SSHD_CONFIG, mounts)
}

/// [`every_file`] with another main file, for the tests.
fn every_file_from(main: &str, mounts: &Mounts) -> Result<(), String> {
    let sight = Sight {
        mounts,
        hidden: Vec::new(),
        list: &fsops::list_config,
    };
    let out = |place: &str| format!("sshd reads {place:?}, which is {}", FsError::NotMounted);
    let mut whole = true;
    let mut patterns = VecDeque::from([main.to_string()]);
    // The same pattern or file again leads to no other place.
    let (mut known, mut seen) = (HashSet::from([main.to_string()]), HashSet::new());
    while let Some(pattern) = patterns.pop_front() {
        match sight.misses(&pattern) {
            Ok(true) => return Err(out(&pattern)),
            Ok(false) => {}
            Err(_) => whole = false,
        }
        let Ok(paths) = fsops::glob_existing(&pattern, Loops::Skip) else {
            whole = false;
            continue;
        };
        for path in paths {
            if seen.contains(&path) {
                continue;
            }
            if seen.len() == sshd::MAX_INCLUDES {
                whole = false;
                break;
            }
            let text = fsops::read_config(&path);
            seen.insert(path);
            let Ok(text) = text else {
                whole = false;
                continue;
            };
            let opened = sshd::opened(&text);
            whole &= opened.whole;
            for key in opened.keys {
                match mounts.hides(Path::new(&key)) {
                    Ok(true) => return Err(out(&key)),
                    Ok(false) => {}
                    Err(_) => whole = false,
                }
            }
            let new = opened.includes.into_iter();
            patterns.extend(new.filter(|pattern| known.insert(pattern.clone())));
        }
    }
    match mounts.idle_automount() {
        Some(point) if !whole => Err(format!(
            "the configuration of sshd cannot be followed to its end, and {point:?} is {}",
            FsError::NotMounted
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fault: `sshd -T` runs although it can skip a file behind an automount that is not mounted, and a
    /// check of that answer is clean. Or it never runs on a normal server.
    #[test]
    fn a_file_out_of_sight_is_found() {
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let dir = dir.join(format!("seawall-sshd-sight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("folder.conf")).unwrap();
        let (b, main) = (dir.join("b.conf"), dir.join("main"));
        let look = |text: &str, nested: &str, point: &str| {
            std::fs::write(&main, text.replace("DIR", dir.to_str().unwrap())).unwrap();
            std::fs::write(&b, nested).unwrap();
            let mounts =
                format!("1 0 0:1 / / ro - ext4 /dev/vda rw\n2 1 0:2 / {point} rw - autofs x rw\n");
            every_file_from(main.to_str().unwrap(), &Mounts::parse(&mounts).unwrap())
        };
        let not = "is behind an automount that is not mounted";
        let in_match = "Match User a\nInclude /none.conf\n";
        for (text, nested, place) in [
            ("Include /x/a.conf\n", "", "/x/a.conf"),
            ("Match all\nInclude /x/*.conf\n", "", "/x/*.conf"),
            (
                "Include DIR/b.conf\nInclude /x/a.conf\n",
                in_match,
                "/x/a.conf",
            ),
            ("Include DIR/b.*\n", "Include /x/a.conf\n", "/x/a.conf"),
            ("Port\nHostKey /x/key\n", "", "/x/key"),
        ] {
            let why = format!("sshd reads {place:?}, which {not}");
            assert_eq!(look(text, nested, "/x"), Err(why));
            assert_eq!(look(text, nested, "/y"), Ok(()), "{place}");
        }
        // A line or a file that the look cannot read can name any place.
        for text in ["Include \"/x y/a.conf\"\n", "Include DIR/folder.conf\n"] {
            let why = look(text, "", "/x").unwrap_err();
            assert!(why.ends_with(&format!("and \"/x\" {not}")), "{why}");
            assert_eq!(look(text, "", "/proc/sys/fs/binfmt_misc"), Ok(()));
        }
        // A file that includes itself.
        assert_eq!(look("Include DIR/main\n", "", "/x"), Ok(()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
