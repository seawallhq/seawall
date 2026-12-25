//! The reads of `sudo_defaults` and `sudo_rules`: the output of `cvtsudoers`.
//!
//! `cvtsudoers` skips an included file that it may not read, and exits 0. So the helper reads the files
//! itself, puts the text of each one in the place of its include line, and hands `cvtsudoers` a text
//! with no include line in it.

use std::path::{Path, PathBuf};

use protocol::parse::sudoers::{self, Include};
use protocol::tables::Program;

use super::{Budget, Cannot, Host};
use crate::fsops::Kind;

/// The main sudoers file.
const SUDOERS: &str = "/etc/sudoers";

/// The folder of the drop-ins, the only one whose files an include line may name.
const FOLDER: &str = "/etc/sudoers.d";

/// The drop-ins of the sudoers file.
const SUDOERS_DROP_INS: &str = "/etc/sudoers.d/*";

/// How deep files can include each other, as in sudo.
const MAX_DEPTH: usize = 128;

/// The most files of one text. A file that includes its own folder twice would never end.
const MAX_FILES: usize = 1024;

/// The most bytes of the files of one text.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// A sudoers file with the text of every file that it includes.
struct Text<'a> {
    host: &'a dyn Host,
    bytes: Vec<u8>,
    budget: Budget,
    files: usize,
}

/// The text of the file and of the files that it includes.
fn text_of(host: &dyn Host, file: &Path) -> Result<Vec<u8>, Cannot> {
    let mut text = Text {
        host,
        bytes: Vec::new(),
        budget: Budget {
            left: MAX_BYTES,
            over: "the sudoers files are too large",
        },
        files: 0,
    };
    text.add(file, 0)?;
    Ok(text.bytes)
}

impl Text<'_> {
    fn add(&mut self, file: &Path, depth: usize) -> Result<(), Cannot> {
        self.files += 1;
        if depth > MAX_DEPTH || self.files > MAX_FILES {
            return Err(Cannot::new("the sudoers files include too many files"));
        }
        let bytes = self.budget.read_bytes(self.host, file)?.map_err(|_| {
            // The name of a file in the folder is not printed.
            Cannot::new(if file == Path::new(SUDOERS) {
                "/etc/sudoers cannot be read"
            } else {
                "a file of /etc/sudoers.d cannot be read"
            })
        })?;
        let mut continues = false;
        for line in bytes.split_inclusive(|c| *c == b'\n') {
            match sudoers::include(line, continues)? {
                None => self.bytes.extend_from_slice(line),
                Some(Include::File(path)) => {
                    let name = path.strip_prefix(FOLDER).and_then(|p| p.strip_prefix('/'));
                    if !name.is_some_and(|name| !name.is_empty() && !name.contains('/')) {
                        return Err(outside());
                    }
                    self.add(Path::new(path), depth + 1)?;
                }
                Some(Include::Folder(path)) => {
                    if path.strip_suffix('/').unwrap_or(path) != FOLDER {
                        return Err(outside());
                    }
                    for drop_in in drop_ins(self.host) {
                        self.add(&drop_in?.1, depth + 1)?;
                    }
                }
            }
            continues = sudoers::goes_on(line);
        }
        if depth > 0 {
            // The line after the include line must not become a part of the last line of the file.
            if continues {
                return Err(Cannot::new("an included sudoers file ends in a backslash"));
            }
            if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                self.bytes.push(b'\n');
            }
        }
        Ok(())
    }
}

fn outside() -> Cannot {
    Cannot::new("a sudoers file includes a path outside /etc/sudoers.d")
}

/// The files that sudo reads for an include of the folder, by name and in its order: regular files
/// after links. A link to nothing is no file. A name whose target cannot be looked at is an error in
/// its place, and a folder that cannot be listed is one error.
fn drop_ins(host: &dyn Host) -> Vec<Result<(String, PathBuf), Cannot>> {
    let unreadable = |_| Cannot::new("/etc/sudoers.d cannot be read");
    let drop_in = |path: PathBuf| {
        let name = path.file_name()?.to_string_lossy().into_owned();
        // A pattern without a match can come back as itself.
        let is_file = || Ok(host.exists_or_link(&path)? && host.kind(&path)? == Some(Kind::File));
        match sudoers::is_drop_in(&name).then(is_file)? {
            Ok(true) => Some(Ok((name, path))),
            Ok(false) => None,
            Err(e) => Some(Err(unreadable(e))),
        }
    };
    match host.glob(SUDOERS_DROP_INS) {
        Ok(paths) => paths.into_iter().filter_map(drop_in).collect(),
        Err(e) => vec![Err(unreadable(e))],
    }
}

/// The output of `cvtsudoers` for a text, as bytes: it prints a byte of the text that is no UTF-8 as it
/// is. `-c ''` ignores `/etc/cvtsudoers.conf`, which can leave rules out. With `expand`, the aliases are
/// expanded.
fn cvtsudoers(host: &dyn Host, text: &[u8], expand: bool) -> Result<Vec<u8>, Cannot> {
    let args: &[&str] = if expand {
        &["-c", "", "-e", "-f", "sudoers"]
    } else {
        &["-c", "", "-f", "sudoers"]
    };
    match host.run_through(Program::Cvtsudoers, args, text) {
        Ok(out) if out.success() => Ok(out.stdout),
        _ => Err(Cannot::new("cvtsudoers failed")),
    }
}

pub(super) fn sudo_defaults(host: &dyn Host) -> Result<String, Cannot> {
    let text = text_of(host, Path::new(SUDOERS))?;
    Ok(sudoers::defaults(&cvtsudoers(host, &text, false)?)?)
}

pub(super) fn sudo_rules(host: &dyn Host) -> Result<String, Cannot> {
    let text = text_of(host, Path::new(SUDOERS))?;
    let plain = cvtsudoers(host, &text, false)?;
    let expanded = cvtsudoers(host, &text, true)?;
    let mut outputs = Vec::new();
    for (name, path) in drop_ins(host).into_iter().flatten() {
        // The rules of a drop-in that cannot be read or converted are in the merged output when sudo
        // includes it, so they stay in the value, under the main file.
        if let Ok(output) = text_of(host, &path).and_then(|text| cvtsudoers(host, &text, false)) {
            outputs.push((name, output));
        }
    }
    Ok(sudoers::rules(&plain, &expanded, &outputs)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    // The empty word after -c leaves two blanks in the key of the fake.
    const PLAIN: &str = "cvtsudoers -c  -f sudoers <main";

    const EXPANDED: &str = "cvtsudoers -c  -e -f sudoers <main";

    /// The text of each file of these tests is its name, which the key of the fake has.
    fn drop_in_call(name: &str) -> String {
        format!("cvtsudoers -c  -f sudoers <{name}")
    }

    /// A machine with a main file that includes nothing.
    fn main_file() -> Fake {
        Fake::new().file(SUDOERS, "main")
    }

    /// The recorded outputs of a machine with the drop-ins 10-a and seawall.
    fn sudo_host(distribution: &str) -> Fake {
        let output = |part: &str| fixture("sudoers", &format!("{distribution}-edge.{part}"));
        main_file()
            .program(PLAIN, 0, &output("plain"))
            .program(EXPANDED, 0, &output("expanded"))
            .program(&drop_in_call("10-a"), 0, &output("10-a"))
            .program(&drop_in_call("seawall"), 0, &output("seawall"))
            .file("/etc/sudoers.d/10-a", "10-a")
            .file("/etc/sudoers.d/seawall", "seawall")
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
            assert!(
                value.contains("\n/etc/sudoers.d/seawall seawall-read root NOPASSWD "),
                "{value}"
            );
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
                main_file(),
                main_file().program(PLAIN, 1, "Defaults use_pty\n"),
                main_file().signal(PLAIN),
            ] {
                assert_eq!(fake.read(fact, None).unwrap_err(), "cvtsudoers failed");
            }
            let empty = main_file().program(PLAIN, 0, "").program(EXPANDED, 0, "");
            assert_eq!(empty.read(fact, None).unwrap(), "none");
            let odd = main_file()
                .program(PLAIN, 0, "guest\n")
                .program(EXPANDED, 0, "guest\n");
            assert_eq!(
                odd.read(fact, None).unwrap_err(),
                "cvtsudoers printed a line of an unexpected form"
            );
        }
        for fake in [
            main_file().program(PLAIN, 0, "guest ALL = ALL\n"),
            main_file()
                .program(PLAIN, 0, "guest ALL = ALL\n")
                .program(EXPANDED, 1, ""),
        ] {
            assert_eq!(
                fake.read(Fact::SudoRules, None).unwrap_err(),
                "cvtsudoers failed"
            );
        }
        let differ = main_file()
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
        let fake = main_file()
            .program_bytes(PLAIN, 0, merged)
            .program_bytes(EXPANDED, 0, merged)
            .program_bytes(&drop_in_call("x"), 0, b"a\xfe ALL = ALL\n")
            .file("/etc/sudoers.d/x", "x")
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
        let without = all.replace("/etc/sudoers.d/10-a ", "/etc/sudoers ");
        assert_eq!(failed, without);
        // The main file here does not include the folder, so its files cannot stop the fact.
        for fake in [
            sudo_host("debian").file("/etc/sudoers.d/10-a", "@include /etc/sudoers.local"),
            sudo_host("debian").no_kind("/etc/sudoers.d/10-a"),
        ] {
            assert_eq!(fake.read(Fact::SudoRules, None), Ok(without.clone()));
        }
    }

    #[test]
    fn sudo_rules_skips_the_names_that_sudo_skips() {
        let mut fake = main_file().program(PLAIN, 0, "guest ALL = /x\n").program(
            EXPANDED,
            0,
            "guest ALL = /x\n",
        );
        let names = ["a.bak", "a~", "b", "gone"];
        for name in &names[..3] {
            fake = fake.file(&format!("/etc/sudoers.d/{name}"), name).program(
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
        let none = main_file().program(PLAIN, 0, "guest ALL = /x\n").program(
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
            let fake = main_file()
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

    /// The fault: an include that cannot be followed loses its rules in silence, or an include that
    /// sudo reads refuses the fact.
    #[test]
    fn each_include_line_becomes_the_text_of_its_files() {
        let folder = [
            "/etc/sudoers.d/b",
            "/etc/sudoers.d/a.x",
            "/etc/sudoers.d/c~",
        ];
        let host = |main: &str| {
            Fake::new()
                .file(SUDOERS, main)
                .file("/etc/sudoers.d/a.x", "a")
                .file("/etc/sudoers.d/b", "b\n  #include /etc/sudoers.d/a.x\nb2")
                .file("/etc/sudoers.d/c~", "c")
                .file("/etc/other", "other")
                .glob_to(SUDOERS_DROP_INS, &folder)
        };
        let sent = |host: &Fake| {
            let text = text_of(host, Path::new(SUDOERS)).map_err(|Cannot(why)| why)?;
            Ok::<_, String>(String::from_utf8(text).unwrap())
        };
        for (line, text) in [
            ("@includedir /etc/sudoers.d", "b\na\nb2\n"),
            (" #includedir\t/etc/sudoers.d/ ", "b\na\nb2\n"),
            ("@include /etc/sudoers.d/a.x", "a\n"),
            ("#includes /etc/sudoers.d", "#includes /etc/sudoers.d\n"),
        ] {
            let host = host(&format!("x\n{line}\ny\n"));
            assert_eq!(sent(&host), Ok(format!("x\n{text}y\n")), "{line}");
        }
        let form = "an include line of sudo has a form that is not read";
        let outside = "a sudoers file includes a path outside /etc/sudoers.d";
        let closed = "a file of /etc/sudoers.d cannot be read";
        for (main, why) in [
            ("@include sudoers.d/b", form),
            ("@include /etc/sudoers.d/%h", form),
            ("@include \"/etc/sudoers.d/b\"", form),
            ("@include /etc/sudoers.d/b # why", form),
            ("@include /etc/sudoers.d/\\b", form),
            ("@include /etc/sudoers.d/b\\", form),
            ("# why \\\n@include /etc/sudoers.d/b", form),
            ("@include /etc/other", outside),
            ("@include /etc/sudoers.d/../other", outside),
            ("@includedir /etc", outside),
            ("@include /etc/sudoers.d/gone", closed),
        ] {
            assert_eq!(sent(&host(main)), Err(why.to_string()), "{main}");
        }
        let main = "@includedir /etc/sudoers.d";
        assert_eq!(
            sent(&host(main).file("/etc/sudoers.d/b", "b \\")),
            Err("an included sudoers file ends in a backslash".to_string())
        );
        assert_eq!(
            sent(&host(main).file("/etc/sudoers.d/b", main)),
            Err("the sudoers files include too many files".to_string())
        );
        // A link to nothing exists and has no kind. A closed target has an error in its place.
        let mut link = host(main).unreadable("/etc/sudoers.d/b");
        link.files.remove(Path::new("/etc/sudoers.d/b"));
        assert_eq!(sent(&link), Ok(String::new()));
        let closed = Err("/etc/sudoers.d cannot be read".to_string());
        assert_eq!(sent(&link.no_kind("/etc/sudoers.d/b")), closed);
    }
}
