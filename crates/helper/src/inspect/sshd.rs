//! The reads of `ssh_password_login`, `sshd_option`, `sshd_host_keys` and `sshd_match_keywords`.
//! `sshd_option` and `sshd_host_keys` run `sshd -T`, and `sshd_match_keywords` reads `sshd_config` and its `Include` files.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use protocol::parse::{ParseError, sshd};
use protocol::tables::Program;

use super::file_meta::lines_of;
use super::{Cannot, Host, run_ok, run_ok_bytes};
use crate::fsops::{FsError, Loops, matches_name};
use crate::mounts::{Mounts, Place};

/// The main sshd configuration file.
const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

const SSHD_FILE: &str = "an sshd configuration file cannot be read";

const SSHD_FOLDER: &str = "a folder of an sshd Include line cannot be read";

const SSHD_T_FAILED: &str = "sshd -T failed";

/// The output of `sshd -T`: the effective configuration of the SSH server.
fn sshd_t(host: &dyn Host) -> Result<String, Cannot> {
    run_ok(host, Program::Sshd, &["-T"], SSHD_T_FAILED)
}

/// The text of the main sshd configuration file.
fn sshd_config(host: &dyn Host) -> Result<String, Cannot> {
    host.read_config(Path::new(SSHD_CONFIG))
        .map_err(|_| Cannot::new(SSHD_FILE))
}

/// The texts of the files that an `Include` pattern matches. A pattern with no file gives none, and
/// a folder on its way that cannot be read is an error. A path that goes through a link to itself
/// that a wildcard finds has no match, as for `sshd`. No more files are read than the scan needs to
/// refuse them.
fn sshd_include(host: &dyn Host, pattern: &str) -> Result<Vec<String>, ParseError> {
    host.glob_existing(pattern, Loops::Skip)
        .map_err(|_| ParseError(SSHD_FOLDER))?
        .iter()
        .take(sshd::MAX_INCLUDES + 1)
        .map(|path| host.read_config(path).map_err(|_| ParseError(SSHD_FILE)))
        .collect()
}

pub(super) fn ssh_password_login(host: &dyn Host) -> Result<String, Cannot> {
    let out = sshd_t(host)?;
    let global = sshd::effective(&out)?;
    // The shell's early returns for "yes *" and "no yes yes": no file is read.
    if global.password || (global.kbd_interactive && global.use_pam) {
        return Ok("enabled".to_string());
    }
    let flags = sshd::match_flags(&sshd_config(host)?, |pattern| sshd_include(host, pattern))?;
    Ok(sshd::password_login(global, flags).to_string())
}

/// Refuses a configuration with an `Include` that goes to a place that this process cannot see: behind an
/// automount that is not mounted here, or below a folder of `hidden`, which the unit replaces. `sshd` skips
/// such a file without a word. So `sshd -t` and `sshd -T` in the service of the fix would accept another
/// configuration than the one that the SSH server reads.
pub(super) fn in_sight(host: &dyn Host, mounts: &Mounts, hidden: &[&str]) -> Result<(), String> {
    let cannot = |what: &str| format!("the Include lines of sshd cannot be followed: {what}");
    let mut folders = mounts.real(hidden);
    folders.extend(hidden.iter().map(PathBuf::from));
    let sight = Sight {
        host,
        mounts,
        hidden: folders,
    };
    let mut out_of_sight = None;
    if !matches!(sight.misses(SSHD_CONFIG), Ok(false)) {
        return Err(cannot(SSHD_FILE));
    }
    let text = sshd_config(host).map_err(|_| cannot(SSHD_FILE))?;
    let scan = sshd::match_flags(&text, |pattern| match sight.misses(pattern) {
        Ok(false) => sshd_include(host, pattern),
        Ok(true) => {
            out_of_sight = Some(pattern.to_string());
            Err(ParseError(SSHD_FOLDER))
        }
        Err(_) => Err(ParseError(SSHD_FOLDER)),
    });
    match (out_of_sight, scan) {
        (Some(pattern), _) => Err(format!(
            "sshd reads {pattern:?}, and the service of the fix cannot see that place. Mount it, or \
             move the file to /etc/ssh, and make a new plan"
        )),
        (None, Err(ParseError(what))) => Err(cannot(what)),
        (None, Ok(_)) => Ok(()),
    }
}

/// What the service of the SSH fix can see.
struct Sight<'a> {
    host: &'a dyn Host,
    mounts: &'a Mounts,
    /// The folders that the unit replaces, with their links followed and as they are written.
    hidden: Vec<PathBuf>,
}

impl Sight<'_> {
    /// Whether a path or a pattern of an `Include` can go to a place that is out of sight.
    fn misses(&self, pattern: &str) -> Result<bool, FsError> {
        let parts: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
        self.misses_below(Path::new("/"), &parts)
    }

    /// The same for the names that are left below the folder `at`.
    fn misses_below(&self, at: &Path, parts: &[&str]) -> Result<bool, FsError> {
        let is_pattern = |part: &&str| part.contains(['*', '?', '[', '\\']);
        let known = parts.iter().position(is_pattern);
        let (known, rest) = parts.split_at(known.unwrap_or(parts.len()));
        // All the names at once, because an automounter can have its mount some folders further down.
        let at = match self.mounts.place(&at.join(known.join("/")), &self.hidden)? {
            Place::OutOfSight => return Ok(true),
            Place::Missing => return Ok(false),
            Place::At(path) => path,
        };
        let Some((first, rest)) = rest.split_first() else {
            return Ok(false);
        };
        for name in self.names(&at, first)? {
            if self.misses_below(&at.join(name), rest)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The names in the folder that a part of a pattern can match. A set or a `\` counts as a match of
    /// every name, so no other reading of it than here can hide a place. As in the C library, only a part
    /// that starts with a dot matches a name with a leading one.
    fn names(&self, at: &Path, part: &str) -> Result<Vec<String>, FsError> {
        let mut names = match self.host.list_config(at) {
            Ok(names) => names,
            Err(e) if e.is_missing() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        names.extend([".", ".."].map(str::to_string));
        let every = part.contains(['[', '\\']);
        let dots = part.starts_with(['.', '\\']);
        names.retain(|name| {
            (dots || !name.starts_with('.'))
                && (every || matches_name(OsStr::new(part), OsStr::new(name)))
        });
        Ok(names)
    }
}

pub(super) fn sshd_option(host: &dyn Host, keyword: &str) -> Result<String, Cannot> {
    Ok(sshd::option(&sshd_t(host)?, keyword)?)
}

/// The metadata of the files of the host keys that `sshd -T` lists. It lists its default keys also
/// when they do not exist, so a missing file is left out.
pub(super) fn sshd_host_keys(host: &dyn Host) -> Result<String, Cannot> {
    let out = run_ok_bytes(host, Program::Sshd, &["-T"], SSHD_T_FAILED)?;
    let paths: Vec<PathBuf> = sshd::host_keys(&out)?
        .into_iter()
        .map(|path| PathBuf::from(OsString::from_vec(path)))
        .collect();
    lines_of(host, &paths)
}

pub(super) fn sshd_match_keywords(host: &dyn Host) -> Result<String, Cannot> {
    Ok(sshd::match_keywords(&sshd_config(host)?, |pattern| {
        sshd_include(host, pattern)
    })?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;
    use rustix::fs::FileType;

    use super::*;
    use crate::inspect::RealHost;
    use crate::inspect::testing::*;

    const DROP_INS: &str = "/etc/ssh/sshd_config.d/*.conf";

    fn effective(triple: &str) -> String {
        let [p, k, u] = triple.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{triple}");
        };
        format!(
            "port 22\npasswordauthentication {p}\nkbdinteractiveauthentication {k}\nusepam {u}\n"
        )
    }

    /// The fault: the fix is accepted for a configuration that its service sees only in part.
    #[test]
    fn an_include_that_the_service_cannot_see_is_refused() {
        // /usr stands for an automount that is not mounted.
        let root = "1 0 0:1 / / ro - ext4 /dev/vda rw\n";
        let auto =
            Mounts::parse(&format!("{root}2 1 0:2 / /usr rw - autofs systemd-1 rw\n")).unwrap();
        let mounted = Mounts::parse(root).unwrap();
        let hidden = ["/proc"];
        let judged = |mounts: &Mounts, text: &str| {
            let host = Fake::new().folder("/", &["proc", "usr"]);
            in_sight(&host.file(SSHD_CONFIG, text), mounts, &hidden)
        };
        for (text, pattern) in [
            ("Include /usr/none/*.conf\n", "/usr/none/*.conf"),
            (
                "Port 22\nInclude /none/a.conf /usr/lib/a.conf\n",
                "/usr/lib/a.conf",
            ),
            ("Include /us?/a.conf\n", "/us?/a.conf"),
        ] {
            let why = judged(&auto, text).unwrap_err();
            assert!(
                why.starts_with(&format!("sshd reads {pattern:?}, and ")),
                "{why}"
            );
            assert_eq!(judged(&mounted, text), Ok(()), "{text}");
        }
        // A folder that the unit replaces, also behind a pattern.
        for text in ["Include /proc/x.conf\n", "Include /pro?/self/*.conf\n"] {
            assert!(judged(&mounted, text).is_err(), "{text}");
        }
        assert_eq!(
            judged(&auto, "Include none.d/*.conf\nMatch User a\nBanner none\n"),
            Ok(())
        );
        // A set matches no `..`, so it does not lead to the link in the folder above.
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let dir = dir.join(format!("seawall-sight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ssh/conf1.d")).unwrap();
        std::os::unix::fs::symlink("/proc/version", dir.join("v.conf")).unwrap();
        let base = dir.display().to_string();
        let judged_in = |text: &str| {
            let host = Fake::new()
                .file(SSHD_CONFIG, text)
                .folder(&base, &["ssh", "v.conf"])
                .folder(&format!("{base}/ssh"), &["conf1.d", ".old"])
                .folder(&format!("{base}/ssh/conf1.d"), &[]);
            in_sight(&host, &mounted, &hidden)
        };
        for part in ["conf[0-9].d", "conf*.d", "[!a]*"] {
            let text = format!("Include {base}/ssh/{part}/*.conf\n");
            assert_eq!(judged_in(&text), Ok(()), "{part}");
        }
        for part in [".*", "\\..", ".[.]"] {
            let text = format!("Include {base}/ssh/{part}/*.conf\n");
            assert!(judged_in(&text).is_err(), "{part}");
        }
        // systemd replaces the folder behind the link, so an `Include` by its real name is out of sight too.
        std::os::unix::fs::symlink("ssh", dir.join("tmp")).unwrap();
        let link = format!("{base}/tmp");
        for name in ["ssh", "tmp"] {
            let text = format!("Include {base}/{name}/a.conf\n");
            let host = Fake::new().file(SSHD_CONFIG, &text);
            assert!(in_sight(&host, &mounted, &[&link]).is_err(), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        // A folder below the one of an automounter, which is mounted already. /usr/lib is a real folder.
        let map = format!(
            "{root}2 1 0:2 / /usr rw - autofs map rw\n3 2 0:3 / /usr/lib ro - tmpfs t rw\n"
        );
        let map = Mounts::parse(&map).unwrap();
        assert_eq!(judged(&map, "Include /usr/lib/a.conf\n"), Ok(()));
        assert!(judged(&map, "Include /usr/share/a.conf\n").is_err());
        // A configuration that cannot be read is not accepted either.
        assert!(in_sight(&Fake::new(), &mounted, &hidden).is_err());
        assert!(judged(&mounted, "Match User a\nInclude /none\n").is_err());
    }

    #[test]
    fn ssh_password_login_reads_the_fixtures() {
        for machine in MACHINES {
            let drop_ins = fixture_names("sshd", &format!("{machine}.sshd_config.d."));
            let paths: Vec<String> = drop_ins
                .iter()
                .map(|n| format!("/etc/ssh/sshd_config.d/{}", n.rsplit_once(".d.").unwrap().1))
                .collect();
            let mut fake = Fake::new()
                .program("sshd -T", 0, &fixture("sshd", &format!("{machine}.sshd-T")))
                .file(
                    SSHD_CONFIG,
                    &fixture("sshd", &format!("{machine}.sshd_config")),
                );
            for (name, path) in drop_ins.iter().zip(&paths) {
                fake = fake.file(path, &fixture("sshd", name));
            }
            let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            fake = fake.matching(DROP_INS, &path_refs);
            let planted = machine.ends_with("planted");
            let want = if planted { "enabled" } else { "disabled" };
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap(),
                want,
                "{machine}"
            );
            if planted {
                // The global value decides: no file is read.
                assert!(fake.read.borrow().is_empty(), "{machine}");
            } else {
                let mut want_read = vec![PathBuf::from(SSHD_CONFIG)];
                want_read.extend(paths.iter().map(PathBuf::from));
                assert_eq!(*fake.read.borrow(), want_read, "{machine}");
            }
        }
    }

    #[test]
    fn ssh_password_login_program_failures() {
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 255, &effective("no no yes")),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
                "sshd -T failed"
            );
        }
        let fake = Fake::new().program("sshd -T", 0, "passwordauthentication maybe\n");
        assert_eq!(
            fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "sshd -T printed no single passwordauthentication, kbdinteractiveauthentication or usepam line"
        );
    }

    #[test]
    fn ssh_password_login_global_triples() {
        // "no yes yes" is enabled with no file read, even when the main file cannot be read.
        for (triple, want) in [
            ("yes no no", "enabled"),
            ("yes yes yes", "enabled"),
            ("no yes yes", "enabled"),
        ] {
            let fake = Fake::new().program("sshd -T", 0, &effective(triple));
            assert_eq!(fake.read(Fact::SshPasswordLogin, None).unwrap(), want);
            assert!(fake.read.borrow().is_empty(), "{triple}");
        }
        for triple in ["no no yes", "no yes no", "no no no"] {
            let fake = Fake::new()
                .program("sshd -T", 0, &effective(triple))
                .file(SSHD_CONFIG, "PasswordAuthentication no\n");
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap(),
                "disabled",
                "{triple}"
            );
        }
    }

    #[test]
    fn ssh_password_login_unreadable_main_file() {
        let fake = Fake::new().program("sshd -T", 0, &effective("no no yes"));
        assert_eq!(
            fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
            SSHD_FILE
        );
    }

    #[test]
    fn ssh_password_login_follows_include_globs() {
        let base = Fake::new()
            .program("sshd -T", 0, &effective("no no yes"))
            .file(
                SSHD_CONFIG,
                "Include /etc/ssh/d/*.conf\nInclude extra.conf\n",
            );
        let fake = Fake::new()
            .program("sshd -T", 0, &effective("no no yes"))
            .file(SSHD_CONFIG, "Include /etc/ssh/d/*.conf\n")
            .matching(
                "/etc/ssh/d/*.conf",
                &["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"],
            )
            .file("/etc/ssh/d/a.conf", "Port 22\n")
            .file(
                "/etc/ssh/d/b.conf",
                "Match User x\n  PasswordAuthentication yes\n",
            );
        assert_eq!(fake.read(Fact::SshPasswordLogin, None).unwrap(), "enabled");
        // A Match block with keyboard-interactive on and the global no no yes.
        let kbd = |triple: &str| {
            Fake::new()
                .program("sshd -T", 0, &effective(triple))
                .file(SSHD_CONFIG, "Include kbd.conf\n")
                .file(
                    "/etc/ssh/kbd.conf",
                    "Match Group g\nKbdInteractiveAuthentication yes\n",
                )
                .read(Fact::SshPasswordLogin, None)
                .unwrap()
        };
        assert_eq!(kbd("no no yes"), "enabled");
        assert_eq!(kbd("no no no"), "disabled");
        // A pattern that matches nothing gives no file.
        assert_eq!(base.read(Fact::SshPasswordLogin, None).unwrap(), "disabled");
        // A link to nothing exists for [ -L ] and cannot be read.
        let dangling = Fake::new()
            .program("sshd -T", 0, &effective("no no yes"))
            .file(SSHD_CONFIG, "Include dangling.conf\n")
            .unreadable("/etc/ssh/dangling.conf");
        assert_eq!(
            dangling.read(Fact::SshPasswordLogin, None).unwrap_err(),
            SSHD_FILE
        );
        // A folder that cannot be read never looks like one with no match.
        let mut closed = base;
        closed.closed.insert("/etc/ssh/d/*.conf".to_string());
        for fact in [Fact::SshPasswordLogin, Fact::SshdMatchKeywords] {
            assert_eq!(closed.read(fact, None).unwrap_err(), SSHD_FOLDER);
        }
        // A configuration error of the parser goes through.
        let bad = Fake::new()
            .program("sshd -T", 0, &effective("no no yes"))
            .file(SSHD_CONFIG, "Match all\nInclude x.conf\n");
        assert_eq!(
            bad.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "an Include line inside a Match block"
        );
    }

    /// A link to itself next to the folder of the file does not hide the file, as for `sshd`.
    #[test]
    fn sshd_include_skips_a_looping_link() {
        let base = std::env::temp_dir().join(format!("seawall-sshd-loop-{}", std::process::id()));
        std::fs::create_dir_all(base.join("ok")).unwrap();
        std::fs::write(base.join("ok/x.conf"), "Port 22\n").unwrap();
        std::os::unix::fs::symlink("loop", base.join("loop")).unwrap();
        let read = sshd_include(&RealHost::new(), &format!("{}/*/x.conf", base.display()));
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(read.unwrap(), ["Port 22\n"]);
    }

    #[test]
    fn sshd_option_reads_the_fixtures() {
        for machine in MACHINES {
            let fake =
                Fake::new().program("sshd -T", 0, &fixture("sshd", &format!("{machine}.sshd-T")));
            for (keyword, want) in [
                ("permitrootlogin", "without-password"),
                ("allowusers", "unset"),
                ("banner", "none"),
                ("listenaddress", "[::]:22\n0.0.0.0:22"),
                ("setenv", "set"),
                ("forcecommand", "none"),
            ] {
                assert_eq!(
                    fake.read(Fact::SshdOption, Some(keyword)).unwrap(),
                    want,
                    "{machine} {keyword}"
                );
            }
            // It reads no file.
            assert!(fake.read.borrow().is_empty(), "{machine}");
        }
    }

    #[test]
    fn sshd_option_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdOption, Some("banner")).unwrap_err();
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 255, "port 22\nbanner none\n"),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(read(fake), "sshd -T failed");
        }
        for (out, reason) in [
            ("", "sshd -T printed no port line"),
            ("banner none\n", "sshd -T printed no port line"),
            (
                "port 22\nbanner\n",
                "sshd -T printed a line of the keyword with no value",
            ),
            (
                "port 22\nbanner unset\n",
                "the value of the keyword is a word that reads as not set",
            ),
            // The value form refuses a control character.
            (
                "port 22\nbanner /etc/a\u{1b}b\n",
                "the value has an unexpected form",
            ),
        ] {
            assert_eq!(
                read(Fake::new().program("sshd -T", 0, out)),
                reason,
                "{out:?}"
            );
        }
    }

    #[test]
    fn sshd_option_output_limit() {
        // The value and its line feed fit in 64 KiB, one more byte does not.
        let read = |len: usize| {
            Fake::new()
                .program(
                    "sshd -T",
                    0,
                    &format!("port 22\nbanner {}\n", "a".repeat(len)),
                )
                .read(Fact::SshdOption, Some("banner"))
        };
        assert_eq!(read(64 * 1024 - 1).unwrap().len(), 64 * 1024 - 1);
        assert_eq!(
            read(64 * 1024).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    const FILE: FileType = FileType::RegularFile;

    #[test]
    fn sshd_host_keys_reads_the_fixtures() {
        for machine in MACHINES {
            let sshd_t = fixture("sshd", &format!("{machine}.sshd-T"));
            let none = Fake::new().program("sshd -T", 0, &sshd_t);
            // The server lists its default keys, and none of the files exists.
            assert_eq!(
                none.read(Fact::SshdHostKeys, None).unwrap(),
                "absent",
                "{machine}"
            );
            let one = none
                .meta("/etc/ssh/ssh_host_ed25519_key", FILE, 0o600, 0)
                .named(0, "root");
            assert_eq!(
                one.read(Fact::SshdHostKeys, None).unwrap(),
                "/etc/ssh/ssh_host_ed25519_key file 0600 root root",
                "{machine}"
            );
            assert!(one.read.borrow().is_empty(), "{machine}");
        }
    }

    #[test]
    fn sshd_host_keys_prints_each_file_of_the_server() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let fake = Fake::new()
            .program_bytes(
                "sshd -T",
                0,
                b"port 22\nhostkey /srv/key\nhostkey /k d/\xff\nhostkey //keys/k\n\
                  hostkey /gone\nhostkey (null)\nhostkey /srv/key\nhostkeyagent none\n",
            )
            .meta("/srv/key", FILE, 0o644, 65_534)
            .meta(OsStr::from_bytes(b"/k d/\xff"), FILE, 0o600, 0)
            .meta("/keys/k", FileType::Symlink, 0o777, 0)
            .named(0, "root")
            .named(65_534, "nobody");
        // A second read starts again and gives the same value.
        for _ in 0..2 {
            assert_eq!(
                fake.read(Fact::SshdHostKeys, None).unwrap(),
                "/k\\040d/\\377 file 0600 root root\n\
                 /keys/k link 0777 root root\n\
                 /srv/key file 0644 nobody nobody"
            );
        }
        let none = Fake::new().program("sshd -T", 0, "port 22\nhostkey (null)\n");
        assert_eq!(none.read(Fact::SshdHostKeys, None).unwrap(), "absent");
    }

    #[test]
    fn sshd_host_keys_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdHostKeys, None).unwrap_err();
        let good = "port 22\nhostkey /a\nhostkey /b\n";
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 1, good),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(read(fake), "sshd -T failed");
        }
        let output = |out: &str| Fake::new().program("sshd -T", 0, out).named(0, "root");
        assert_eq!(read(output("hostkey /a\n")), "sshd -T printed no port line");
        assert_eq!(
            read(output("port 22\nhostkey a\n")),
            "sshd -T printed a hostkey line with no absolute path"
        );
        // One key that cannot be read makes the fact unreadable, never a shorter list.
        assert_eq!(
            read(output(good).meta("/a", FILE, 0o600, 0).unreadable("/b")),
            "lstat failed"
        );
        assert_eq!(
            read(output(good).meta("/a", FILE, 0o600, 7)),
            "getent failed"
        );
    }

    #[test]
    fn sshd_match_keywords_reads_the_fixtures() {
        for machine in MACHINES {
            // No program is there, so the fact runs none.
            let mut fake = Fake::new().file(
                SSHD_CONFIG,
                &fixture("sshd", &format!("{machine}.sshd_config")),
            );
            let mut paths = Vec::new();
            for name in fixture_names("sshd", &format!("{machine}.sshd_config.d.")) {
                let path = format!(
                    "/etc/ssh/sshd_config.d/{}",
                    name.rsplit_once(".d.").unwrap().1
                );
                fake = fake.file(&path, &fixture("sshd", &name));
                paths.push(path);
            }
            let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            fake = fake.matching(DROP_INS, &refs);
            assert_eq!(
                fake.read(Fact::SshdMatchKeywords, None).unwrap(),
                "none",
                "{machine}"
            );
            let mut want_read = vec![PathBuf::from(SSHD_CONFIG)];
            want_read.extend(paths.iter().map(PathBuf::from));
            assert_eq!(*fake.read.borrow(), want_read, "{machine}");
        }
    }

    #[test]
    fn sshd_match_keywords_follows_include_globs() {
        let fake = Fake::new()
            .file(
                SSHD_CONFIG,
                "Include d/*.conf\nInclude none.conf\nMatch User x\nBanner none\n",
            )
            .matching(
                "/etc/ssh/d/*.conf",
                &["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"],
            )
            .file("/etc/ssh/d/a.conf", "Port 22\n")
            .file("/etc/ssh/d/b.conf", "Match all\nSKeyAuthentication yes\n");
        assert_eq!(
            fake.read(Fact::SshdMatchKeywords, None).unwrap(),
            "banner\nkbdinteractiveauthentication"
        );
    }

    #[test]
    fn a_pattern_of_too_many_files_is_not_read_to_its_end() {
        let paths: Vec<String> = (0..2000).map(|i| format!("/etc/ssh/d/{i}")).collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let mut fake = Fake::new()
            .file(SSHD_CONFIG, "Include d/*\n")
            .matching("/etc/ssh/d/*", &paths);
        for path in &paths {
            fake = fake.file(path, "Port 22\n");
        }
        assert_eq!(
            fake.read(Fact::SshdMatchKeywords, None).unwrap_err(),
            "Include lines name too many files"
        );
        // The main file and one file more than the scan takes.
        assert_eq!(fake.read.borrow().len(), sshd::MAX_INCLUDES + 2);
    }

    #[test]
    fn sshd_match_keywords_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdMatchKeywords, None).unwrap_err();
        assert_eq!(read(Fake::new()), SSHD_FILE);
        // A link to nothing exists for [ -L ] and cannot be read.
        assert_eq!(
            read(
                Fake::new()
                    .file(SSHD_CONFIG, "Include dangling.conf\n")
                    .unreadable("/etc/ssh/dangling.conf")
            ),
            SSHD_FILE
        );
        assert_eq!(
            read(Fake::new().file(SSHD_CONFIG, "Match all\nInclude x.conf\n")),
            "an Include line inside a Match block"
        );
    }
}
