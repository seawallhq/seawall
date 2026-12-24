//! The reads of `sudo_defaults` and `sudo_rules`: the output of `cvtsudoers`.

use protocol::parse::sudoers;
use protocol::tables::Program;

use super::{Cannot, Host, run_ok_bytes};

/// The main sudoers file.
const SUDOERS: &str = "/etc/sudoers";

/// The drop-ins of the sudoers file.
const SUDOERS_DROP_INS: &str = "/etc/sudoers.d/*";

/// The output of `cvtsudoers` for the file and the files that it includes, as bytes: it prints a byte
/// of the file that is no UTF-8 as it is. `-c ''` ignores
/// `/etc/cvtsudoers.conf`, which can leave rules out. With `expand`, the aliases are expanded.
fn cvtsudoers(host: &dyn Host, file: &str, expand: bool) -> Result<Vec<u8>, Cannot> {
    let args: &[&str] = if expand {
        &["-c", "", "-e", "-f", "sudoers", file]
    } else {
        &["-c", "", "-f", "sudoers", file]
    };
    run_ok_bytes(host, Program::Cvtsudoers, args, "cvtsudoers failed")
}

pub(super) fn sudo_defaults(host: &dyn Host) -> Result<String, Cannot> {
    Ok(sudoers::defaults(&cvtsudoers(host, SUDOERS, false)?)?)
}

pub(super) fn sudo_rules(host: &dyn Host) -> Result<String, Cannot> {
    let plain = cvtsudoers(host, SUDOERS, false)?;
    let expanded = cvtsudoers(host, SUDOERS, true)?;
    let mut drop_ins = Vec::new();
    for path in host.glob(SUDOERS_DROP_INS) {
        // A pattern without a match comes back as itself.
        if !host.exists_or_link(&path) {
            continue;
        }
        let Some(path) = path.to_str() else {
            continue;
        };
        let name = path.rsplit('/').next().unwrap_or(path);
        if !sudoers::is_drop_in(name) {
            continue;
        }
        // The rules of a drop-in that cannot be read are in the merged output, so they stay in the
        // value, under the main file.
        if let Ok(output) = cvtsudoers(host, path, false) {
            drop_ins.push((name.to_string(), output));
        }
    }
    Ok(sudoers::rules(&plain, &expanded, &drop_ins)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    // The empty word after -c leaves two blanks in the key of the fake.
    const PLAIN: &str = "cvtsudoers -c  -f sudoers /etc/sudoers";

    const EXPANDED: &str = "cvtsudoers -c  -e -f sudoers /etc/sudoers";

    fn drop_in_call(name: &str) -> String {
        format!("{PLAIN}.d/{name}")
    }

    /// The recorded outputs of a machine with the drop-ins 10-a and seawall.
    fn sudo_host(distribution: &str) -> Fake {
        let output = |part: &str| fixture("sudoers", &format!("{distribution}-edge.{part}"));
        Fake::new()
            .program(PLAIN, 0, &output("plain"))
            .program(EXPANDED, 0, &output("expanded"))
            .program(&drop_in_call("10-a"), 0, &output("10-a"))
            .program(&drop_in_call("seawall"), 0, &output("seawall"))
            .file("/etc/sudoers.d/10-a", "")
            .file("/etc/sudoers.d/seawall", "")
            .glob_to(
                SUDOERS_DROP_INS,
                &["/etc/sudoers.d/10-a", "/etc/sudoers.d/seawall"],
            )
    }

    #[test]
    fn sudo_facts_run_the_exact_commands() {
        for distribution in ["debian", "ubuntu"] {
            let fake = sudo_host(distribution);
            let value = fake.read(Fact::SudoDefaults, None).unwrap();
            assert!(value.contains("!use_pty - all"), "{value}");
            assert_eq!(*fake.ran.borrow(), [PLAIN]);
            fake.ran.borrow_mut().clear();
            let value = fake.read(Fact::SudoRules, None).unwrap();
            assert!(
                value.contains("/etc/sudoers.d/10-a guest ALL NOPASSWD ALL"),
                "{value}"
            );
            assert!(!value.contains("seawall"), "{value}");
            assert_eq!(
                *fake.ran.borrow(),
                [
                    PLAIN.to_string(),
                    EXPANDED.to_string(),
                    drop_in_call("10-a"),
                    drop_in_call("seawall"),
                ]
            );
        }
    }

    #[test]
    fn sudo_facts_when_cvtsudoers_fails() {
        for fact in [Fact::SudoDefaults, Fact::SudoRules] {
            for fake in [
                Fake::new(),
                Fake::new().program(PLAIN, 1, "Defaults use_pty\n"),
                Fake::new().signal(PLAIN),
            ] {
                assert_eq!(fake.read(fact, None).unwrap_err(), "cvtsudoers failed");
            }
            let empty = Fake::new().program(PLAIN, 0, "").program(EXPANDED, 0, "");
            assert_eq!(empty.read(fact, None).unwrap(), "none");
            let odd = Fake::new()
                .program(PLAIN, 0, "guest\n")
                .program(EXPANDED, 0, "guest\n");
            assert_eq!(
                odd.read(fact, None).unwrap_err(),
                "cvtsudoers printed a line of an unexpected form"
            );
        }
        for fake in [
            Fake::new().program(PLAIN, 0, "guest ALL = ALL\n"),
            Fake::new()
                .program(PLAIN, 0, "guest ALL = ALL\n")
                .program(EXPANDED, 1, ""),
        ] {
            assert_eq!(
                fake.read(Fact::SudoRules, None).unwrap_err(),
                "cvtsudoers failed"
            );
        }
        let differ = Fake::new()
            .program(PLAIN, 0, "guest ALL = ALL\n")
            .program(EXPANDED, 0, "");
        assert_eq!(
            differ.read(Fact::SudoRules, None).unwrap_err(),
            "the plain and the expanded output of cvtsudoers differ in their statements"
        );
    }

    /// The raw bytes reach the parser: two rules that differ only in bytes that are no UTF-8 are two
    /// lines, and a rule of a drop-in finds its file. A second read gives the same value.
    #[test]
    fn sudo_facts_keep_the_bytes_of_the_rules() {
        let merged =
            b"Defaults passprompt=caf\xe9, use_pty\n\na\xff ALL = ALL\n\na\xfe ALL = ALL\n";
        let fake = Fake::new()
            .program_bytes(PLAIN, 0, merged)
            .program_bytes(EXPANDED, 0, merged)
            .program_bytes(&drop_in_call("x"), 0, b"a\xfe ALL = ALL\n")
            .file("/etc/sudoers.d/x", "")
            .glob_to(SUDOERS_DROP_INS, &["/etc/sudoers.d/x"]);
        for _ in 0..2 {
            assert_eq!(
                fake.read(Fact::SudoRules, None).unwrap(),
                "/etc/sudoers a\\377 - - ALL\n/etc/sudoers.d/x a\\376 - - ALL"
            );
            assert_eq!(
                fake.read(Fact::SudoDefaults, None).unwrap(),
                "passprompt set all\nuse_pty - all"
            );
        }
    }

    #[test]
    fn a_sudo_drop_in_that_cannot_be_read_loses_no_rule() {
        let all = sudo_host("debian").read(Fact::SudoRules, None).unwrap();
        let failed = sudo_host("debian")
            .program(&drop_in_call("10-a"), 1, "")
            .read(Fact::SudoRules, None)
            .unwrap();
        assert_eq!(failed, all.replace("/etc/sudoers.d/10-a ", "/etc/sudoers "));
        // Seawall's own rules show when its file cannot be read.
        let own = sudo_host("debian")
            .signal(&drop_in_call("seawall"))
            .read(Fact::SudoRules, None)
            .unwrap();
        assert!(own.starts_with(&all));
        assert!(own.contains("\n/etc/sudoers seawall-read root NOPASSWD "));
    }

    #[test]
    fn sudo_rules_skips_the_names_that_sudo_skips() {
        let mut fake = Fake::new().program(PLAIN, 0, "guest ALL = /x\n").program(
            EXPANDED,
            0,
            "guest ALL = /x\n",
        );
        let names = ["a.bak", "a~", "b", "gone"];
        for name in &names[..3] {
            fake = fake.file(&format!("/etc/sudoers.d/{name}"), "").program(
                &drop_in_call(name),
                0,
                "guest ALL = /x\n",
            );
        }
        let paths = names.map(|n| format!("/etc/sudoers.d/{n}"));
        fake = fake.glob_to(SUDOERS_DROP_INS, &paths.each_ref().map(String::as_str));
        assert_eq!(
            fake.read(Fact::SudoRules, None).unwrap(),
            "/etc/sudoers.d/b guest - - /x"
        );
        assert_eq!(
            fake.ran.borrow()[2..],
            [drop_in_call("b")],
            "only b is converted"
        );
        // No drop-in: the pattern comes back as itself and does not exist.
        let none = Fake::new().program(PLAIN, 0, "guest ALL = /x\n").program(
            EXPANDED,
            0,
            "guest ALL = /x\n",
        );
        assert_eq!(
            none.read(Fact::SudoRules, None).unwrap(),
            "/etc/sudoers guest - - /x"
        );
        assert_eq!(none.ran.borrow().len(), 2);
    }

    #[test]
    fn a_sudo_value_over_the_limit_is_not_printed() {
        let rules = |n: usize| {
            (0..n)
                .map(|i| format!("guest ALL = /usr/bin/program-{i:05}\n\n"))
                .collect::<String>()
        };
        for (n, fits) in [(1000, true), (3000, false)] {
            let fake = Fake::new()
                .program(PLAIN, 0, &rules(n))
                .program(EXPANDED, 0, &rules(n));
            let value = fake.read(Fact::SudoRules, None);
            if fits {
                assert_eq!(value.unwrap().lines().count(), n);
            } else {
                assert_eq!(value.unwrap_err(), "the value has an unexpected form");
            }
        }
    }
}
