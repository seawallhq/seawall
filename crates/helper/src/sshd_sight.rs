//! Whether `sshd -T` sees every file that the SSH server reads.
//!
//! `sshd` skips an `Include` that it cannot open without a word, and `sshd -T` still exits 0. When the file is
//! behind an automount that is not mounted, a fact would describe another configuration. So the SSH reader
//! and the helper as root look here first. The look reads files and starts no program.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use protocol::parse::sshd;

use crate::fsops::{self, FsError, Loops};
use crate::mounts::{Mounts, Place, Sight};

/// The main sshd configuration file.
pub(crate) const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

/// What the unit of the SSH reader hides: its `InaccessiblePaths=`. `sshd` would find no `Include` file there and say
/// nothing. A test compares the list with the unit.
const READER_HIDDEN: [&str; 14] = [
    "/boot",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/pki/tls/private",
    "/etc/security/opasswd",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/ssl/private",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/root/.ssh",
    "/var/backups/gshadow.bak",
    "/var/backups/shadow.bak",
    "/var/lib/seawall-target",
];

/// The host keys of a configuration that names none.
const DEFAULT_HOST_KEYS: [&str; 3] = [
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
];

/// Refuses `sshd -T` when `sshd` can open a file behind an automount that is not mounted. Every `Include`,
/// `HostKey` and `HostCertificate` line counts, and the default host keys when no line names one. No error ends the
/// look early. When a file or a line cannot be read, the look does not know every place. Then an automount with
/// nothing mounted on it is enough.
pub(crate) fn every_file(mounts: &Mounts) -> Result<(), String> {
    every_file_from(SSHD_CONFIG, mounts, &[]).map(|_| ())
}

/// [`every_file`] in the service of the SSH reader. An `Include` that goes to a place that its unit hides is refused
/// too, and so is every configuration that the look cannot follow to its end. A host key there is no error of the
/// look. The result has these keys, because `sshd -T` fails when it can load no key at all.
pub(crate) fn every_file_of_the_reader(mounts: &Mounts) -> Result<Vec<String>, String> {
    every_file_from(SSHD_CONFIG, mounts, &READER_HIDDEN)
}

/// The reason for an `sshd -T` that failed, when the unit hides host keys: `sshd` writes their names only to its
/// standard error, which the helper does not read.
pub(crate) fn hidden_host_keys(keys: &[String]) -> Option<String> {
    let keys: Vec<String> = keys.iter().map(|key| format!("{key:?}")).collect();
    let (host_key, all) = match keys.len() {
        0 => return None,
        1 => ("host key", keys.join("")),
        _ => ("host keys", keys.join(", ")),
    };
    Some(format!("the service hides the {host_key} {all}"))
}

/// [`every_file`] with another main file and the folders that a unit hides. Gives the host keys in these folders.
pub(crate) fn every_file_from(
    main: &str,
    mounts: &Mounts,
    hidden: &[&str],
) -> Result<Vec<String>, String> {
    let mut folders = mounts.real(hidden);
    folders.extend(hidden.iter().map(PathBuf::from));
    let sight = Sight {
        mounts,
        hidden: folders,
        list: &fsops::list_config,
    };
    let out = |place: &str| match hidden {
        [] => format!("sshd reads {place:?}, which is {}", FsError::NotMounted),
        _ => format!(
            "sshd reads {place:?}, which is {} or in a place that the service hides",
            FsError::NotMounted
        ),
    };
    let mut whole = true;
    let (mut host_keys, mut certificates) = (Vec::new(), Vec::new());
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
            let text = fsops::as_sshd(fsops::read_config(&path));
            seen.insert(path);
            let text = match text {
                Ok(text) => text,
                // A link to nothing. The look at the pattern has judged the place that it goes to.
                Err(e) if e.is_missing() => continue,
                Err(_) => {
                    whole = false;
                    continue;
                }
            };
            let opened = sshd::opened(&text);
            whole &= opened.whole;
            host_keys.extend(opened.host_keys);
            certificates.extend(opened.certificates);
            let new = opened.includes.into_iter();
            patterns.extend(new.filter(|pattern| known.insert(pattern.clone())));
        }
    }
    // A default key can be a link to any place.
    if host_keys.is_empty() {
        host_keys.extend(DEFAULT_HOST_KEYS.map(str::to_string));
    }
    for key in host_keys.iter().chain(&certificates) {
        // The place of a byte that is no UTF-8 is not known.
        whole &= !key.contains(char::REPLACEMENT_CHARACTER);
        match mounts.place(Path::new(key), &[]) {
            Ok(Place::OutOfSight) => {
                let why = FsError::NotMounted;
                return Err(format!("sshd reads {key:?}, which is {why}"));
            }
            Ok(_) => {}
            Err(_) => whole = false,
        }
    }
    host_keys.retain(|key| {
        let place = mounts.place(Path::new(key), &sight.hidden);
        matches!(place, Ok(Place::OutOfSight))
    });
    if whole {
        return Ok(host_keys);
    }
    let place = match (mounts.idle_automount(), hidden) {
        (Some(point), _) => format!("{point:?} is {}", FsError::NotMounted),
        (None, []) => return Ok(host_keys),
        (None, _) => "a line can go to a place that the service hides".to_string(),
    };
    Err(format!(
        "the configuration of sshd cannot be followed to its end, and {place}"
    ))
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
            every_file_from(
                main.to_str().unwrap(),
                &Mounts::parse(&mounts).unwrap(),
                &[],
            )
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
            assert_eq!(look(text, nested, "/y"), Ok(vec![]), "{place}");
        }
        // A line or a file that the look cannot read can name any place.
        for text in ["Include \"/x y/a.conf\"\n", "Include DIR/folder.conf\n"] {
            let why = look(text, "", "/x").unwrap_err();
            assert!(why.ends_with(&format!("and \"/x\" {not}")), "{why}");
            assert_eq!(look(text, "", "/proc/sys/fs/binfmt_misc"), Ok(vec![]));
        }
        // Only `sshd` knows the files of these patterns, so `b.conf` can be one, and the place of this key.
        let nested = "Include /x/a.conf\n";
        for text in [
            "Include DIR/[^x]*.conf\n",
            "Include DIR/b\u{fffd}\n",
            "HostKey /x\u{fffd}/key\n",
        ] {
            let why = look(text, nested, "/x").unwrap_err();
            assert!(why.ends_with(&format!("and \"/x\" {not}")), "{why}");
        }
        let why = format!("sshd reads \"/x/a.conf\", which {not}");
        assert_eq!(look("Include DIR/[!x][.]conf\n", nested, "/x"), Err(why));
        // One file more than the look reads. The last one could name any place.
        let many = dir.join("many");
        std::fs::create_dir(&many).unwrap();
        for number in 0..sshd::MAX_INCLUDES {
            std::fs::write(many.join(number.to_string()), "").unwrap();
        }
        let why = look("Include DIR/many/*\n", "", "/x").unwrap_err();
        assert!(why.ends_with(&format!("and \"/x\" {not}")), "{why}");
        std::fs::remove_file(many.join("0")).unwrap();
        assert_eq!(look("Include DIR/many/*\n", "", "/x"), Ok(vec![]));
        // The folder that the unit of the SSH reader hides, with nothing out of sight on the server itself.
        let hidden = |text: &str, folders: &[&str]| {
            std::fs::write(&main, text).unwrap();
            let mounts = Mounts::parse("1 0 0:1 / / ro - ext4 /dev/vda rw\n").unwrap();
            every_file_from(main.to_str().unwrap(), &mounts, folders)
        };
        let text = "Include /x/*.conf\n";
        let why = hidden(text, &["/x"]).unwrap_err();
        assert!(why.ends_with("in a place that the service hides"), "{why}");
        assert_eq!(hidden(text, &[]), Ok(vec![]));
        // `sshd -T` fails when it can load no host key, so no fact is wrong without a word.
        let keys = "HostKey /x/key # don't\nHostKey /y/key\nHostCertificate /x/key.pub\n";
        assert_eq!(hidden(keys, &["/x"]), Ok(vec!["/x/key".to_string()]));
        // With no `HostKey` line, sshd opens its default keys.
        let key = "/etc/ssh/ssh_host_rsa_key";
        assert_eq!(look("HostKey /y/key\n", "", "/etc/ssh"), Ok(vec![]));
        let why = format!("sshd reads {key:?}, which {not}");
        assert_eq!(look("Port 22\n", "", "/etc/ssh"), Err(why));
        assert_eq!(hidden("Port 22\n", &[key]), Ok(vec![key.to_string()]));
        // Any line that the look cannot follow can go to the hidden folder.
        for text in ["Include DIR/[^x]*.conf\n", "Include \"/x y/a.conf\"\n"] {
            let text = text.replace("DIR", dir.to_str().unwrap());
            let why = hidden(&text, &["/x"]).unwrap_err();
            assert!(why.ends_with("a place that the service hides"), "{why}");
            assert_eq!(hidden(&text, &[]), Ok(vec![]));
        }
        // A link to nothing or to the null device has no lines. Another device can have some. A link to the hidden
        // folder is out of sight.
        let link = dir.join("link.conf");
        for (to, clean) in [
            ("/none/a.conf", true),
            ("/dev/null", true),
            ("/dev/zero", false),
            ("/x/a.conf", false),
        ] {
            std::os::unix::fs::symlink(to, &link).unwrap();
            let text = format!("Include {}/link*\n", dir.display());
            assert_eq!(hidden(&text, &["/x"]).is_ok(), clean, "{to}");
            std::fs::remove_file(&link).unwrap();
        }
        // A file that includes itself.
        assert_eq!(look("Include DIR/main\n", "", "/x"), Ok(vec![]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The fault: `sshd -T` fails because of a hidden host key, and the reason does not name the key.
    #[test]
    fn the_reason_names_each_hidden_host_key() {
        let reason = |keys: &[&str]| {
            let keys: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
            hidden_host_keys(&keys)
        };
        assert_eq!(reason(&[]), None);
        let one = "the service hides the host key \"/x/a\"";
        assert_eq!(reason(&["/x/a"]).unwrap(), one);
        let two = "the service hides the host keys \"/x/a\", \"/x/b\"";
        assert_eq!(reason(&["/x/a", "/x/b"]).unwrap(), two);
    }

    /// The fault: the unit of the SSH reader hides one place more, and the look does not know it.
    #[test]
    fn the_look_knows_every_place_that_the_unit_hides() {
        let unit = include_str!("../../../helper/seawall-read-ssh@.service");
        let hidden = |unit: &str| {
            let lines = unit.lines();
            let lines = lines.filter_map(|line| line.strip_prefix("InaccessiblePaths="));
            let mut paths: Vec<String> = lines
                .flat_map(str::split_whitespace)
                .map(|path| path.trim_start_matches(['-', '+']).to_string())
                .collect();
            paths.sort();
            paths
        };
        assert_eq!(hidden(unit), READER_HIDDEN);
        assert_ne!(
            hidden(&format!("{unit}InaccessiblePaths=-/x\n")),
            READER_HIDDEN
        );
        // Each of these gives the service another folder in the place of one of the server.
        for word in [
            "TemporaryFileSystem=",
            "PrivateTmp=",
            "PrivateDevices=",
            "ProtectHome=",
        ] {
            assert!(!unit.lines().any(|line| line.starts_with(word)), "{word}");
        }
    }
}
