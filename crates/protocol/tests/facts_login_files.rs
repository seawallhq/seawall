//! The arguments of `root_path`, `shell_settings` and `shells`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use std::collections::BTreeMap;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::login_shell::shell_settings;
use protocol::parse::shell_settings::{
    self, environment_path, login_defs_value, root_folders, root_path_value, uid_min,
};

use common::{each_file_has_a_secret, fixture, holds_no_secret, home, takes_no_argument};

const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];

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
                "/gone" => ("absent", home(9, 0o1777).unwrap()),
                "/a" => ("directory", home(0, 0o755).unwrap()),
                _ => ("file", home(7, 0o2775).unwrap()),
            })
        },
        |uid| format!("u{uid}"),
        |gid| format!("g{gid}"),
    )
    .unwrap();
    assert_eq!(
        value,
        "/a directory 0755 u0 g0\n/gone absent 1777 u9 g0\n. relative - - -\nbin relative - - -\n\
         /b\\040c file 2775 u7 g0"
    );
    assert_eq!(asked, ["/a", "/gone", "/b c"]);
    assert!(Fact::RootPath.can_print(&value));
    let failed = root_path_value(
        &folders,
        |_| Err(ParseError("place")),
        |_| String::new(),
        |_| String::new(),
    );
    assert_eq!(failed, Err(ParseError("place")));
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

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("shell_settings");
    holds_no_secret(|text| {
        let files = ["/etc/profile", "/root/.profile", "/etc/profile.d/a.sh"];
        let mut files: BTreeMap<String, String> = files
            .map(|path| (path.to_string(), text.to_string()))
            .into();
        let settings = format!("{:?}", shell_settings(&mut files));
        vec![
            format!("{:?}", uid_min(text)),
            format!("{:?}", login_defs_value(text, "ENV_SUPATH")),
            format!("{:?}", root_folders(text, text)),
            shell_settings::shells(text),
            settings,
        ]
    });
}
