//! The reads of `ssh_password_login`, `sshd_option` and `sshd_match_keywords`. `sshd_option` runs
//! `sshd -T`, and `sshd_match_keywords` reads `sshd_config` and its `Include` files.

use std::path::Path;

use protocol::parse::{ParseError, sshd};
use protocol::tables::Program;

use super::{Cannot, Host, run_ok};

/// The main sshd configuration file.
const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

const SSHD_FILE: &str = "an sshd configuration file cannot be read";

/// The output of `sshd -T`: the effective configuration of the SSH server.
fn sshd_t(host: &dyn Host) -> Result<String, Cannot> {
    run_ok(host, Program::Sshd, &["-T"], "sshd -T failed")
}

/// The text of the main sshd configuration file.
fn sshd_config(host: &dyn Host) -> Result<String, Cannot> {
    host.read_config(Path::new(SSHD_CONFIG))
        .map_err(|_| Cannot::new(SSHD_FILE))
}

/// The texts of the files that an `Include` pattern matches. A path that does not exist, such as a
/// pattern with no file, is left out.
fn sshd_include(host: &dyn Host, pattern: &str) -> Result<Vec<String>, ParseError> {
    host.glob(pattern)
        .iter()
        .filter(|path| host.exists_or_link(path))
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

pub(super) fn sshd_option(host: &dyn Host, keyword: &str) -> Result<String, Cannot> {
    Ok(sshd::option(&sshd_t(host)?, keyword)?)
}

pub(super) fn sshd_match_keywords(host: &dyn Host) -> Result<String, Cannot> {
    Ok(sshd::match_keywords(&sshd_config(host)?, |pattern| {
        sshd_include(host, pattern)
    })?)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use protocol::facts::Fact;

    use super::*;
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
            fake = fake.glob_to(DROP_INS, &path_refs);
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
            .glob_to(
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
        // A pattern that matches nothing gives the pattern itself, which does not exist: skipped.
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
        // A configuration error of the parser goes through.
        let bad = Fake::new()
            .program("sshd -T", 0, &effective("no no yes"))
            .file(SSHD_CONFIG, "Match all\nInclude x.conf\n");
        assert_eq!(
            bad.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "an Include line inside a Match block"
        );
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
            fake = fake.glob_to(DROP_INS, &refs);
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
            .glob_to(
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
