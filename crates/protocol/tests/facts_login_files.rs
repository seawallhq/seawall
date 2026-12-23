//! The arguments of `root_path`, `shell_settings` and `shells`, and the parsers of the facts on
//! recorded outputs and on inline cases.

mod common;

use protocol::facts::Fact;
use protocol::parse::shell_settings::{
    self, LoginFiles, environment_path, login_defs_value, read_script, root_folders,
    root_path_value, uid_min,
};
use protocol::parse::{FileMeta, ParseError};

use common::{
    each_file_has_a_secret, fixture, fixture_names, holds_no_secret, home, takes_no_argument,
};

const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];

fn lines(system: &str, root: &str, tmout: &str) -> String {
    format!("umask_system {system} -\numask_root {root} -\ntmout {tmout}")
}

#[test]
fn arguments() {
    takes_no_argument(Fact::Shells);
    takes_no_argument(Fact::RootPath);
    takes_no_argument(Fact::ShellSettings);
}

#[test]
fn shells_lines() {
    for (text, want) in [
        ("", "none"),
        ("# /bin/sh\n\n", "none"),
        ("/bin/sh\n/bin/bash", "/bin/sh\n/bin/bash"),
        (
            "  /bin/sh # note\n/bin/x#y\n/bin/z w\n",
            "/bin/sh\n/bin/x\n/bin/z",
        ),
        // Text before the first slash is dropped, and a # before it skips the line.
        ("sh /bin/sh\nx#/bin/no\nbash\n", "/bin/sh"),
        ("/bin/s\u{e9}\\\r\n", "/bin/s\\303\\251\\134"),
        ("/bin/sh\n/bin/sh\n", "/bin/sh\n/bin/sh"),
    ] {
        let value = shell_settings::shells(text);
        assert_eq!(value, want, "{text:?}");
        assert!(Fact::Shells.can_print(&value), "{value:?}");
    }
}

#[test]
fn uid_min_forms() {
    let error = ParseError("UID_MIN of /etc/login.defs is not a decimal number");
    for (text, want) in [
        ("", Ok(1000)),
        ("#UID_MIN 5\nSYS_UID_MIN 7\nUID_MINX 8\n", Ok(1000)),
        ("UID_MIN", Ok(1000)),
        ("UID_MIN\t\t 2000", Ok(2000)),
        ("UID_MIN 2000\nUID_MIN 3000\n", Ok(3000)),
        ("  UID_MIN \"2100\"  \n", Ok(2100)),
        ("UID_MIN 0", Ok(0)),
        ("UID_MIN 4294967295", Ok(4_294_967_295)),
        ("UID_MIN 4294967296", Err(error)),
        ("UID_MIN 02000", Err(error)),
        ("UID_MIN 0x900", Err(error)),
        ("UID_MIN 2200 # c", Err(error)),
        ("UID_MIN -1", Err(error)),
        ("UID_MIN \"\"", Err(error)),
    ] {
        assert_eq!(uid_min(text), want, "{text:?}");
    }
}

#[test]
fn environment_path_forms() {
    let some = |path: &str| Ok(Some(path.to_string()));
    for (text, want) in [
        ("", Ok(None)),
        ("XPATH=/a\nPATHX=/b\nPATH =/c\n#PATH=/d\n", Ok(None)),
        ("PATH=/a:/b", some("/a:/b")),
        ("  export PATH='/x:/y'\n", some("/x:/y")),
        ("PATH=\"/x:/y\"\n", some("/x:/y")),
        ("PATH=/a#b", some("/a")),
        ("PATH=/first\nPATH=/second\nA=/c\n", some("/second")),
        ("PATH=\"/q\" # note", some("/q\" ")),
        ("PATH=/a:$HOME", some("/a:$HOME")),
        ("PATH=/a\"", some("/a\"")),
        ("PATH=\"/a", some("/a")),
        ("PATH=/a  ", some("/a  ")),
        ("PATH=/a\r\n", some("/a\r")),
        ("PATH=\n", some("")),
        // A name with no value removes the variable.
        ("PATH=/a\nPATH\n", Ok(None)),
        // A comment does not continue.
        ("# c \\\nPATH=/a#x\\\n", some("/a")),
    ] {
        assert_eq!(environment_path(text), want, "{text:?}");
    }
    let continues = ParseError("a line of /etc/environment continues on the next line");
    for text in ["PATH=/a\\\n:/b", "A=1\\ \nPATH=/a\n", "PATH=/a\nB=\\"] {
        assert_eq!(environment_path(text), Err(continues), "{text:?}");
    }
}

#[test]
fn root_folders_and_root_path() {
    let default = vec![
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    let current = [vec!["."], default.clone()].concat();
    for (login_defs, environment, want) in [
        // With no ENV_SUPATH, the built-in folders of su and login.
        ("", "", default.clone()),
        (
            "ENV_PATH PATH=/user\n#ENV_SUPATH /no\n",
            "",
            default.clone(),
        ),
        ("", "PATH=/bin:/c", [default, vec!["/c"]].concat()),
        ("ENV_SUPATH PATH=/a:/b\n", "PATH=/c", vec!["/a", "/b", "/c"]),
        // The last entry, with and without PATH=.
        (
            "ENV_SUPATH PATH=/one\n  ENV_SUPATH\t\"PATH=/two:/x\"\n#ENV_SUPATH /no\n",
            "",
            vec!["/two", "/x"],
        ),
        ("ENV_SUPATH /a:/b", "", vec!["/a", "/b"]),
        // Each folder once, and each empty element as the current folder.
        (
            "ENV_SUPATH PATH=/a:/b:/a",
            "PATH=/b:/c:/a",
            vec!["/a", "/b", "/c"],
        ),
        ("ENV_SUPATH PATH=:/a::/b:", "PATH=.", vec![".", "/a", "/b"]),
        ("ENV_SUPATH PATH=\n", "", vec!["."]),
        ("ENV_SUPATH /s", "PATH=", vec!["/s", "."]),
        (
            "ENV_SUPATH /s",
            "PATH=bin:../x:~/y",
            vec!["/s", "bin", "../x", "~/y"],
        ),
        ("ENV_SUPATH /s", "PATH=/a b:/a/", vec!["/s", "/a b", "/a/"]),
        // The name alone: the current folder, then the folders without that entry.
        ("ENV_SUPATH", "", current.clone()),
        ("\tENV_SUPATH \t\r\n", "", current.clone()),
        ("ENV_SUPATH /a\nENV_SUPATH\n", "", vec![".", "/a"]),
        ("ENV_SUPATH\nENV_SUPATH /a\n", "", vec!["/a"]),
        (
            "ENV_SUPATH\nENV_SUPATHX\n#ENV_SUPATH /no\n",
            "PATH=/bin:/c",
            [current, vec!["/c"]].concat(),
        ),
    ] {
        assert_eq!(
            root_folders(login_defs, environment).unwrap(),
            want,
            "{login_defs:?} {environment:?}"
        );
    }
    assert!(root_folders("", "PATH=/a\\\n").is_err());

    let folders = ["/a", "/gone", ".", "bin", "/b c"].map(str::to_string);
    let mut asked = Vec::new();
    let value = root_path_value(
        &folders,
        |path| {
            asked.push(path.to_string());
            Ok::<_, ParseError>(match path {
                "/gone" => None,
                "/a" => home(0, 0o755),
                _ => Some(FileMeta {
                    kind: "file",
                    mode: 0o1777,
                    uid: 7,
                    gid: 8,
                }),
            })
        },
        |path| {
            assert_eq!(path, "/gone");
            Ok(home(9, 0o1777).unwrap())
        },
        |uid| format!("u{uid}"),
        |gid| format!("g{gid}"),
    )
    .unwrap();
    assert_eq!(
        value,
        "/a directory 0755 u0 g0\n/gone absent 1777 u9 g0\n. relative - - -\nbin relative - - -\n\
         /b\\040c file 1777 u7 g8"
    );
    assert_eq!(asked, ["/a", "/gone", "/b c"]);
    assert!(Fact::RootPath.can_print(&value));
    let failed = root_path_value(
        &folders,
        |_| Err(ParseError("stat")),
        |_| panic!("no folder is absent"),
        |_| String::new(),
        |_| String::new(),
    );
    assert_eq!(failed, Err(ParseError("stat")));
    // An absent folder whose parent cannot be read.
    let failed = root_path_value(
        &folders,
        |_| Ok(None),
        |_| Err(ParseError("parent")),
        |_| String::new(),
        |_| String::new(),
    );
    assert_eq!(failed, Err(ParseError("parent")));
}

#[test]
fn fixtures_login_files() {
    for distribution in DISTRIBUTIONS {
        let read = |file: &str| fixture("shell_settings", &format!("{distribution}.{file}"));
        assert_eq!(uid_min(&read("login.defs")), Ok(1000), "{distribution}");
        let shells = shell_settings::shells(&read("shells"));
        assert!(
            shells.starts_with("/bin/sh\n/usr/bin/sh\n/bin/bash\n"),
            "{shells}"
        );
        assert_eq!(
            shells.lines().count(),
            if distribution == "debian-13" { 8 } else { 9 }
        );
        assert!(Fact::Shells.can_print(&shells));
        let mut want = vec![
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ];
        if distribution == "ubuntu-24.04" {
            want.extend(["/usr/games", "/usr/local/games", "/snap/bin"]);
        }
        let folders = root_folders(&read("login.defs"), &read("environment")).unwrap();
        assert_eq!(folders, want, "{distribution}");
    }
}

/// The value of `shell_settings` for a login shell with these files.
fn settings(files: &LoginFiles) -> String {
    let value = shell_settings::shell_settings(files);
    assert!(Fact::ShellSettings.can_print(&value), "{value:?}");
    value
}

/// The umask and the `TMOUT` words of a file on its own, such as `022` and `900 readonly`.
fn script(text: &str) -> (String, String) {
    let value = settings(&LoginFiles {
        profile: text.to_string(),
        ..LoginFiles::default()
    });
    let lines: Vec<&str> = value.split('\n').collect();
    let umask = lines[0].split(' ').nth(1).unwrap().to_string();
    assert_eq!(lines[1], format!("umask_root {umask} -"));
    (umask, lines[2].strip_prefix("tmout ").unwrap().to_string())
}

#[test]
fn umask_commands() {
    for (text, want) in [
        ("", "unset"),
        ("umask 022", "022"),
        ("umask 0027\n", "027"),
        ("umask 7", "007"),
        ("umask 1777", "777"),
        ("umask 01022", "022"),
        ("umask 10022", "other"),
        ("umask 8", "other"),
        ("umask u=rwx,g=rx,o=", "other"),
        ("umask $MASK", "other"),
        ("umask \"$(cat /m)\"", "other"),
        ("umask `cat /m`", "other"),
        ("umask \"027\"", "027"),
        ("umask '027'", "027"),
        ("umask 0\\\n27", "027"),
        ("umask 077 022", "077"),
        ("umask 022\r\n", "other"),
        // Options, and a umask that only prints.
        ("umask 027; umask", "027"),
        ("umask 027; umask -S", "027"),
        ("umask 027; umask -p", "027"),
        ("umask 027; umask -S 022", "022"),
        ("umask 027; umask -p 022", "022"),
        ("umask 027; umask -- 022", "022"),
        ("umask 027; umask -x 022", "other"),
        // The last one wins.
        ("umask 027\numask 022", "022"),
        ("umask 022\n\numask 027\n", "027"),
        // Redirections are no arguments.
        ("umask 077; umask 022 2>/dev/null", "022"),
        ("umask 077; umask 022 > /dev/null 2>&1", "022"),
        ("umask 077; >/dev/null umask 022", "022"),
        ("umask 077; umask 022 &>/dev/null", "022"),
        ("umask 077; umask >/tmp/022", "077"),
        ("umask 077; echo a >&2 && umask 022", "022"),
        // Where a command starts.
        ("true && umask 022", "022"),
        ("true || umask 022", "022"),
        ("true | umask 022", "022"),
        ("true & umask 022", "022"),
        ("if true; then umask 022; else umask 027; fi", "027"),
        ("while true; do umask 022; done", "022"),
        ("if umask 022; then :; fi", "022"),
        ("! umask 022", "022"),
        ("time umask 022", "022"),
        ("{ umask 022; }", "022"),
        ("f() { umask 022; }", "022"),
        ("f() {\n\tumask 022\n}", "022"),
        ("function f { umask 022; }", "022"),
        ("X=1 umask 022", "022"),
        ("X=$(date) Y='a b' umask 022", "022"),
        ("a=(x y) umask 022", "022"),
        ("command umask 022", "022"),
        ("command -p umask 022", "022"),
        ("builtin umask 022", "022"),
        ("X=1 builtin command umask 022", "022"),
        ("\\umask 022", "022"),
        ("'umask' 022", "022"),
        ("umask 027; command -v umask 022", "027"),
        ("umask 027; echo umask 022", "027"),
        ("umask 027; echo $(date) umask 022", "027"),
        ("umask 027; xumask 022; umask022", "027"),
        // Comments.
        ("umask 027 # umask 022", "027"),
        ("umask 027\n# umask 022\n\t#umask 022", "027"),
        ("umask 027;# umask 022\n", "027"),
        ("umask 027; echo a#b; umask 022", "022"),
        ("umask 027; echo ${#x}; umask 022", "022"),
        ("umask 027; echo $(id)#; umask 022", "022"),
        ("# don't\numask 022", "022"),
        // Quotes.
        ("umask 027; echo 'a; umask 022'", "027"),
        ("umask 027; echo 'a\numask 022\n'", "027"),
        ("umask 027; echo \"a\numask 022\n\"", "027"),
        ("umask 027; echo \"a\\\"; umask 022\"", "027"),
        ("umask 027; echo it\\'s; umask 022", "022"),
        ("umask 027; echo $'it\\'s'; umask 022", "022"),
        ("umask 027; echo 'a\\'; umask 022", "022"),
        ("umask 027; echo \"it's\"; umask 022", "022"),
        ("umask 027; echo \"$(echo \")\" ')')\"; umask 022", "022"),
        // Parentheses and backquotes are another shell.
        ("umask 027; (umask 022)", "027"),
        ("umask 027; (cd /; umask 022)\n", "027"),
        ("umask 027; x=$(umask 022)", "027"),
        ("umask 027; x=$(true; umask 022; echo $(umask 022))", "027"),
        ("umask 027; echo `true; umask 022`", "027"),
        ("umask 027; echo `true # c`; umask 022", "022"),
        ("umask 027; cat <(true; umask 022)", "027"),
        ("umask 027; ( # it's (\numask 022\n); umask 026", "026"),
        // Case patterns.
        ("umask 027; case x in x) umask 022;; esac", "022"),
        ("umask 027; case x in (x) umask 022;; esac", "022"),
        ("case $X in\n a|b)\n  :;;\nesac\numask 022", "022"),
        // A here-document that holds an apostrophe hides the rest.
        ("umask 027\ncat <<E\ndon't\nE\numask 022\n", "other"),
        (
            "umask 027\ncat <<-E >/dev/null\ntext\nE\numask 022\n",
            "022",
        ),
        // An open quote, parenthesis or backquote at the end.
        ("umask 027\necho 'a", "other"),
        ("umask 027\necho \"a", "other"),
        ("umask 027\necho (a", "other"),
        ("umask 027\necho `a", "other"),
        ("echo $(a \")\"", "other"),
    ] {
        assert_eq!(script(text).0, want, "{text:?}");
    }
}

#[test]
fn tmout_commands() {
    for (text, want) in [
        ("", "unset not-readonly"),
        ("TMOUT=900", "900 not-readonly"),
        ("TMOUT=0", "0 not-readonly"),
        ("TMOUT=0900", "900 not-readonly"),
        ("TMOUT='900'", "900 not-readonly"),
        ("A=1 TMOUT=\"900\" B=2", "900 not-readonly"),
        ("TMOUT=", "other not-readonly"),
        ("TMOUT=15m", "other not-readonly"),
        ("TMOUT=-1", "other not-readonly"),
        ("TMOUT=$X", "other not-readonly"),
        ("TMOUT=2147483647", "2147483647 not-readonly"),
        ("TMOUT=2147483648", "other not-readonly"),
        ("TMOUT=900; TMOUT+=1", "other not-readonly"),
        ("TMOUT=900; TMOUT[0]=1", "other not-readonly"),
        ("XTMOUT=900; TMOUTX=900; tmout=900", "unset not-readonly"),
        ("export TMOUT=900", "900 not-readonly"),
        ("export A=1 TMOUT=900", "900 not-readonly"),
        ("TMOUT=900; export TMOUT", "900 not-readonly"),
        ("declare -x TMOUT=900", "900 not-readonly"),
        ("readonly TMOUT=900", "900 readonly"),
        ("TMOUT=900; readonly TMOUT", "900 readonly"),
        ("TMOUT=900\nreadonly TMOUT\nexport TMOUT\n", "900 readonly"),
        ("declare -r TMOUT=900", "900 readonly"),
        ("declare -x -r TMOUT=900", "900 readonly"),
        ("typeset -xr TMOUT=600", "600 readonly"),
        ("readonly -- TMOUT=600", "600 readonly"),
        ("readonly OTHER=1; TMOUT=600", "600 not-readonly"),
        ("readonly TMOUT", "unset readonly"),
        (
            "TMOUT=600; readonly -p; readonly -f TMOUT",
            "600 not-readonly",
        ),
        // Nothing changes a read-only variable.
        ("readonly TMOUT=900; TMOUT=5", "900 readonly"),
        ("readonly TMOUT=900; unset TMOUT", "900 readonly"),
        ("readonly TMOUT=900; echo 'a", "900 readonly"),
        // An assignment before a command holds only for the command.
        ("TMOUT=1 true", "unset not-readonly"),
        ("TMOUT=900; TMOUT=1 read x", "900 not-readonly"),
        ("TMOUT=900; unset TMOUT", "unset not-readonly"),
        ("TMOUT=900; unset -v A TMOUT", "unset not-readonly"),
        ("TMOUT=900; unset -f TMOUT", "900 not-readonly"),
        ("TMOUT=900; unset A", "900 not-readonly"),
        ("TMOUT=900 # TMOUT=1", "900 not-readonly"),
        ("(TMOUT=900)", "unset not-readonly"),
        ("echo TMOUT=900", "unset not-readonly"),
        ("TMOUT=900; echo 'a", "other not-readonly"),
    ] {
        assert_eq!(script(text).1, want, "{text:?}");
    }
}

/// The files of a login shell whose source points are those of the distributions.
fn login_files() -> LoginFiles {
    LoginFiles {
        profile: "if true; then . /etc/bash.bashrc; fi\n\
                  for i in /etc/profile.d/*.sh; do . $i; done\n"
            .to_string(),
        root_profile: "[ -f ~/.bashrc ] && . ~/.bashrc\n".to_string(),
        ..LoginFiles::default()
    }
}

/// A line after a source point wins over the sourced file, and a line before it does not.
#[test]
fn the_order_of_the_login_files() {
    let set = |umask: &str, tmout: &str| format!("umask {umask}\nTMOUT={tmout}\n");
    let base = login_files();
    let mut files = base.clone();
    assert_eq!(
        settings(&files),
        lines("unset", "unset", "unset not-readonly")
    );
    files.profile = set("001", "1") + &base.profile;
    assert_eq!(settings(&files), lines("001", "001", "1 not-readonly"));
    files.bash_bashrc = set("002", "2");
    assert_eq!(settings(&files), lines("002", "002", "2 not-readonly"));
    // Between the two source points.
    files.profile = files
        .profile
        .replace("fi\n", &format!("fi\n{}", set("003", "3")));
    assert_eq!(settings(&files), lines("003", "003", "3 not-readonly"));
    files.profile_d = vec![
        ("a.sh".to_string(), set("004", "4")),
        ("b.sh".to_string(), set("005", "5")),
    ];
    assert_eq!(settings(&files), lines("005", "005", "5 not-readonly"));
    files.profile += &set("006", "6");
    assert_eq!(settings(&files), lines("006", "006", "6 not-readonly"));
    // The files of root change umask_root only.
    files.root_profile = set("007", "7") + &base.root_profile;
    assert_eq!(settings(&files), lines("006", "007", "6 not-readonly"));
    files.root_bashrc = set("010", "8");
    assert_eq!(settings(&files), lines("006", "010", "6 not-readonly"));
    files.root_profile += &set("011", "9");
    assert_eq!(settings(&files), lines("006", "011", "6 not-readonly"));
    // A readonly in a sourced file keeps its value.
    files.profile_d[0].1 = "readonly TMOUT=600\n".to_string();
    assert_eq!(settings(&files), lines("006", "011", "600 readonly"));
    // An open quote in a sourced file ends at that file.
    files.bash_bashrc = "echo 'a\n".to_string();
    files.profile_d.clear();
    files.root_profile = base.root_profile.clone();
    files.root_bashrc.clear();
    files.profile = base.profile.clone();
    assert_eq!(
        settings(&files),
        lines("other", "other", "other not-readonly")
    );
    files.profile += &set("022", "5");
    assert_eq!(settings(&files), lines("022", "022", "5 not-readonly"));
}

#[test]
fn the_source_points() {
    let mut files = LoginFiles {
        bash_bashrc: "umask 001".to_string(),
        profile_d: vec![("a.sh".to_string(), "umask 002".to_string())],
        root_bashrc: "umask 003".to_string(),
        ..LoginFiles::default()
    };
    // A file with no reference is not read.
    assert_eq!(
        settings(&files),
        lines("unset", "unset", "unset not-readonly")
    );
    for (profile, want) in [
        (". /etc/bash.bashrc", "001"),
        ("source /etc/bash.bashrc", "001"),
        ("[ -f /etc/bash.bashrc ] && . \"/etc/bash.bashrc\"", "001"),
        ("command . /etc/bash.bashrc", "001"),
        ("[ -f /etc/bash.bashrc ]", "unset"),
        ("# . /etc/bash.bashrc", "unset"),
        (". /etc/other", "unset"),
        (". /etc/bash.bashrc; umask 027; . /etc/bash.bashrc", "001"),
        ("umask 027; . /etc/bash.bashrc; umask 026", "026"),
        ("for i in /etc/profile.d/*.sh; do . $i; done", "002"),
        (
            "for i in $(run-parts --regex '^[a-z)]*$' /etc/profile.d); do . $i; done",
            "002",
        ),
        ("for i in /etc/other.d/*.sh; do . $i; done", "unset"),
        ("ls /etc/profile.d", "unset"),
    ] {
        files.profile = profile.to_string();
        assert_eq!(
            settings(&files),
            lines(want, want, "unset not-readonly"),
            "{profile:?}"
        );
    }
    files.profile.clear();
    for (root_profile, want) in [
        (". ~/.bashrc", "003"),
        (
            "if [ -f \"$HOME/.bashrc\" ]; then\n. \"$HOME/.bashrc\"\nfi",
            "003",
        ),
        ("source /root/.bashrc", "003"),
        (". /etc/bash.bashrc", "unset"),
        ("#. ~/.bashrc", "unset"),
    ] {
        files.root_profile = root_profile.to_string();
        assert_eq!(
            settings(&files),
            lines("unset", want, "unset not-readonly"),
            "{root_profile:?}"
        );
    }
}

/// Debian's `run-parts` pattern lists fewer names than the glob of Ubuntu.
#[test]
fn the_names_of_profile_d() {
    let glob = "for i in /etc/profile.d/*.sh; do . $i; done";
    let run_parts = "for i in $(run-parts --list /etc/profile.d); do . $i; done";
    for (name, listed) in [
        ("a.sh", true),
        ("a.b.sh", true),
        ("_a-1.sh", true),
        ("0.sh", true),
        ("a+b.sh", false),
        ("-a.sh", false),
        ("a b.sh", false),
        ("\u{e9}.sh", false),
        (".sh", false),
        ("a.txt", false),
    ] {
        for (profile, read) in [(glob, true), (run_parts, listed)] {
            let files = LoginFiles {
                profile: profile.to_string(),
                profile_d: vec![(name.to_string(), "umask 022".to_string())],
                ..LoginFiles::default()
            };
            let want = if read { "022" } else { "unset" };
            assert_eq!(
                settings(&files),
                lines(want, want, "unset not-readonly"),
                "{name:?} {profile:?}"
            );
        }
    }
}

/// The recorded login files of a distribution.
fn recorded_files(distribution: &str) -> LoginFiles {
    let read = |file: &str| fixture("shell_settings", &format!("{distribution}.{file}"));
    let prefix = format!("{distribution}.profile.d.");
    LoginFiles {
        profile: read("profile"),
        bash_bashrc: read("bash.bashrc"),
        profile_d: fixture_names("shell_settings", &prefix)
            .iter()
            .map(|name| {
                let file = name.strip_prefix(&prefix).unwrap();
                (
                    file.strip_suffix(".txt").unwrap().to_string(),
                    fixture("shell_settings", name),
                )
            })
            .collect(),
        root_profile: read("root.profile"),
        root_bashrc: read("root.bashrc"),
    }
}

/// The recorded files set nothing. With a line added, the value is the one that a login bash of
/// each distribution showed for the same line.
#[test]
fn fixtures_shell_settings() {
    for distribution in DISTRIBUTIONS {
        let clean = recorded_files(distribution);
        assert!(clean.profile_d.len() >= 3, "{distribution}");
        let unset = "unset not-readonly";
        assert_eq!(
            settings(&clean),
            lines("unset", "unset", unset),
            "{distribution}"
        );
        // Every file is read to its end: no quote or parenthesis stays open.
        for (name, text) in &clean.profile_d {
            assert_eq!(script(&format!("{text}\numask 022\n")).0, "022", "{name}");
        }
        for text in [
            &clean.profile,
            &clean.bash_bashrc,
            &clean.root_profile,
            &clean.root_bashrc,
        ] {
            let steps = read_script(&format!("{text}\numask 022\n"));
            assert_eq!(
                steps.last(),
                Some(&shell_settings::Step::Umask(
                    shell_settings::Setting::Number(0o22)
                )),
                "{distribution}"
            );
        }

        let extra = |files: &mut LoginFiles, name: &str, text: &str| {
            files.profile_d.push((name.to_string(), text.to_string()));
        };
        let check = |change: &dyn Fn(&mut LoginFiles), want: String| {
            let mut files = clean.clone();
            change(&mut files);
            assert_eq!(settings(&files), want, "{distribution}");
        };
        check(
            &|f| {
                extra(f, "zz.sh", "umask 027\n");
                f.profile += "umask 022\n";
            },
            lines("022", "022", unset),
        );
        check(
            &|f| {
                extra(f, "zz.sh", "umask 027\n");
                f.profile.insert_str(0, "umask 022\n");
            },
            lines("027", "027", unset),
        );
        check(
            &|f| {
                f.root_bashrc += "umask 027\n";
                f.root_profile += "umask 022\n";
            },
            lines("unset", "022", unset),
        );
        check(
            &|f| {
                f.root_bashrc += "umask 027\n";
                f.root_profile.insert_str(0, "umask 022\n");
            },
            lines("unset", "027", unset),
        );
        check(
            &|f| {
                extra(f, "zz.sh", "TMOUT=600\n");
                f.profile += "TMOUT=0\n";
            },
            lines("unset", "unset", "0 not-readonly"),
        );
        check(
            &|f| {
                f.bash_bashrc.insert_str(0, "umask 027\n");
                extra(f, "zz.sh", "umask 022\n");
            },
            lines("022", "022", unset),
        );
        check(
            &|f| {
                f.root_bashrc += "umask 077\n";
                f.root_profile = "# nothing\n".to_string();
            },
            lines("unset", "unset", unset),
        );
        // Debian lists the files with run-parts, which skips a name with a +.
        let plus = if distribution == "debian-13" {
            "unset"
        } else {
            "077"
        };
        check(
            &|f| extra(f, "a+b.sh", "umask 077\n"),
            lines(plus, plus, unset),
        );
        check(
            &|f| extra(f, "a.b.sh", "umask 077\n"),
            lines("077", "077", unset),
        );
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("shell_settings");
    holds_no_secret(|text| {
        vec![
            format!("{:?}", uid_min(text)),
            format!("{:?}", login_defs_value(text, "ENV_SUPATH")),
            format!("{:?}", root_folders(text, text)),
            shell_settings::shells(text),
            shell_settings::shell_settings(&LoginFiles {
                profile: text.to_string(),
                bash_bashrc: text.to_string(),
                profile_d: vec![("a.sh".to_string(), text.to_string())],
                root_profile: text.to_string(),
                root_bashrc: text.to_string(),
            }),
        ]
    });
}
