//! The arguments and the value form of `scan`, and its readers on inline cases.

use protocol::args::ArgError;
use protocol::facts::{Fact, MAX_CLASS_LINES, MAX_LEFT_OUT, MAX_LEFT_OUT_BYTES, SCAN_CLASSES};
use protocol::parse::ParseError;
use protocol::parse::dpkg_info::{
    Difference, Diversion, diversions, list_paths, listed_package, summed_paths, verified,
};
use protocol::parse::mountinfo::mounts;
use protocol::parse::nsswitch::sources;

#[test]
fn arguments() {
    let check = |words: &[&str]| Fact::Scan.check_arguments(words);
    let long = format!("/{}", "a".repeat(200));
    assert_eq!(check(&[]), Ok(()));
    assert_eq!(check(&[long.as_str(); 16]), Ok(()));
    let count = ArgError::Count {
        expected: 16,
        got: 17,
    };
    assert_eq!(check(&["/srv"; 17]), Err(count));
    let longer = format!("{long}a");
    for bad in [
        "", "/", "srv", "/srv/", "//srv", "/a/./b", "/a/../b", "/a b", "/a\\", "/\u{e9}", &longer,
    ] {
        let form = Err(ArgError::Form { index: 2 });
        assert_eq!(check(&["/srv", bad]), form, "{bad:?}");
    }
    assert!(Fact::Scan.reads_alone() && !Fact::Unit.reads_alone());
    assert_eq!(Fact::Scan.unknown_id_reason(), None);
}

/// A scan with these lines for the class, each counted, and this last line.
fn scan(class: &str, lines: &[&str], last: &str) -> String {
    let mut value = String::new();
    for name in SCAN_CLASSES {
        let own = if name == class { lines } else { &[] };
        for line in own {
            value += &format!("{name} {line}\n");
        }
        value += &format!("count {name} {}\n", own.len());
        value += &format!("sha256 {name} {}\n", "0a".repeat(32));
    }
    value + "count left_out 0\n" + last
}

#[test]
fn value_form() {
    let prints = |value: &str| Fact::Scan.can_print(value);
    for last in [
        "complete",
        "incomplete deadline",
        "incomplete unreadable",
        "incomplete output_limit",
    ] {
        assert!(prints(&scan("", &[], last)), "{last}");
    }
    for last in ["", "incomplete", "incomplete x", "complete\n", "complete x"] {
        assert!(!prints(&scan("", &[], last)), "{last}");
    }
    for (class, good, bad) in [
        (
            "setuid",
            &[
                "4755 root root passwd verified /usr/bin/passwd",
                "2755 root 12 libc6:amd64 modified /a\\040b",
                "4755 a a none unknown /a",
            ][..],
            &[
                "4755 root root none verified /a",
                "4755 root root none modified /a",
                "4755 root root Passwd verified /a",
                "4755 root root passwd clean /a",
                "4755 root root passwd verified a",
                "4755 root root /a",
            ][..],
        ),
        (
            "world_writable",
            &["0666 a b /a"],
            &["666 a b /a", "0666 a b /a b"],
        ),
        ("sticky_missing", &["0777 a b /a"], &["0777 a /a"]),
        ("unowned", &["0 4294967295 /a"], &["a b /a", "1 -1 /a"]),
        ("unresolved", &["1 2 /a"], &["1 /a"]),
        ("log_file", &["0644 a b /var/log/a"], &["0644 a b /a\u{e9}"]),
        ("system_program", &["0775 a b /bin/a"], &["0775 a b"]),
        ("system_library", &["0775 a b /lib/a"], &["0775 a b"]),
        (
            "home_file",
            &["netrc 0600 a /a", "dotfile_writable 0666 a /a"],
            &["bashrc 0666 a /a", "0600 a /a"],
        ),
        ("unread", &["/a", "/a\\012count"], &["a", "0600 /a"]),
    ] {
        assert!(prints(&scan(class, good, "complete")), "{class}");
        for line in bad {
            assert!(!prints(&scan(class, &[line], "complete")), "{class} {line}");
        }
    }
    // The count covers the lines that do not print, and never fewer than those that do.
    let one = scan("unread", &["/a"], "complete");
    assert!(prints(&one.replace("count unread 1", "count unread 9000")));
    for (from, to) in [
        ("count unread 1", "count unread 0"),
        ("count unread 1", "count unread x"),
        ("count unread 1\n", ""),
        ("sha256 unread 0a", "sha256 unread 0A"),
        ("sha256 unread 0a", "sha256 unread "),
        ("unread /a\ncount unread 1", "count unread 1\nunread /a"),
        ("count setuid 0", "count unowned 0"),
        ("count home_file 0\n", "count home_file 0\nunowned 1 1 /a\n"),
    ] {
        assert_eq!(one.matches(from).count(), 1, "{from}");
        assert!(!prints(&one.replace(from, to)), "{from:?} to {to:?}");
    }
    let most = vec!["/a"; MAX_CLASS_LINES + 1];
    assert!(prints(&scan("unread", &most[1..], "complete")));
    assert!(!prints(&scan("unread", &most, "complete")));

    // The section with the left-out mounts.
    let section = |lines: &str| scan("", &[], "complete").replace("count left_out 0\n", lines);
    let path = |bytes: usize| format!("left_out /{}\n", "a".repeat(bytes - 11));
    let whole = path(MAX_LEFT_OUT_BYTES / 8).repeat(8);
    let many = "left_out /a\n".repeat(MAX_LEFT_OUT);
    let count = format!("count left_out {MAX_LEFT_OUT}\n");
    for (lines, good) in [
        ("left_out /a\\040b\ncount left_out 9\n".to_string(), true),
        (format!("{many}{count}"), true),
        (format!("{whole}{count}"), true),
        // A scan that does not say what it left out.
        (String::new(), false),
        ("left_out /a\n".to_string(), false),
        (
            "left_out /a\nleft_out /b\ncount left_out 1\n".to_string(),
            false,
        ),
        ("left_out /a b\ncount left_out 1\n".to_string(), false),
        ("left_out a\ncount left_out 1\n".to_string(), false),
        // One path, and one byte, over the limit.
        (format!("{many}left_out /a\ncount left_out 65\n"), false),
        (
            format!(
                "{}{}{count}",
                path(MAX_LEFT_OUT_BYTES / 8).repeat(7),
                path(MAX_LEFT_OUT_BYTES / 8 + 1)
            ),
            false,
        ),
    ] {
        assert_eq!(prints(&section(&lines)), good, "{lines}");
    }
}

#[test]
fn the_mounts() {
    let text = b"22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
        30 22 0:27 /a\\040b /mnt/x\\134\\012y rw,idmapped shared:2 master:1 - fuse.x  rw\n";
    let got = mounts(text).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].id, got[0].parent, got[0].device), (22, 1, (8, 2)));
    assert_eq!(
        (&got[0].folder[..], &got[0].kind[..]),
        (&b"/"[..], &b"ext4"[..])
    );
    assert_eq!(got[1].root, b"/a b");
    assert_eq!(got[1].folder, b"/mnt/x\\\ny");
    assert_eq!(got[1].kind, b"fuse.x");
    assert_eq!([got[0].idmapped, got[1].idmapped], [false, true]);
    for bad in [
        "",
        "\n",
        "22 1 8:2 / / rw ext4 /dev/sda2 rw",
        "22 1 8:2 / / rw -",
        "22 1 8 / / rw - ext4 a rw",
        "x 1 8:2 / / rw - ext4 a rw",
        "22 1 8:2 / a rw - ext4 a rw",
        "22 1 8:2 / /a\\04 rw - ext4 a rw",
        "22 1 8:2 / / rw - ext4 a rw\n\n",
    ] {
        assert!(mounts(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn the_lists_of_dpkg() {
    assert_eq!(listed_package("libc6:amd64.list"), Some("libc6:amd64"));
    assert_eq!(listed_package("passwd.list"), Some("passwd"));
    for name in ["passwd.md5sums", ".list", "a b.list", "a:.list", "none"] {
        assert_eq!(listed_package(name), None, "{name}");
    }
    let paths: Vec<&[u8]> = vec![b"/.", b"/a b", b"/\xff"];
    assert_eq!(list_paths(b"/.\n/a b\n/\xff\n"), Ok(paths));
    assert_eq!(list_paths(b""), Ok(Vec::new()));
    assert!(list_paths(b"/a\nb\n").is_err() && list_paths(b"/a\n\n/b\n").is_err());

    let sum = "0123456789abcdef0123456789abcdef";
    let text = format!("{sum}  usr/bin/a b\n{sum}  ./c\n");
    let paths = vec![b"/usr/bin/a b".to_vec(), b"/c".to_vec()];
    assert_eq!(summed_paths(text.as_bytes()), Ok(paths));
    for bad in [format!("{sum} a"), format!("{sum}  "), "0  a".to_string()] {
        assert!(summed_paths(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn the_diversions_of_dpkg() {
    let text = b"/bin/sh\n/bin/sh.distrib\ndash\n/a\n/a.distrib\n:\n";
    let diversion = |from, to, by| Diversion { from, to, by };
    let want = vec![
        diversion(&b"/bin/sh"[..], &b"/bin/sh.distrib"[..], Some("dash")),
        diversion(b"/a", b"/a.distrib", None),
    ];
    assert_eq!(diversions(text), Ok(want));
    assert_eq!(diversions(b""), Ok(Vec::new()));
    for bad in ["/a\n/b\n", "/a\nb\n:\n", "/a\n/b\n\n", "/a\n/b\n:\n/c\n"] {
        assert!(diversions(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn the_output_of_dpkg_verify() {
    use Difference::{Content, Other};
    let text =
        b"??5?????? c /etc/a b\n??5??????   /b\n????????? c /c\nmissing     /d (No access)\n";
    let want: Vec<(Difference, &[u8])> = vec![
        (Content, b"/etc/a b"),
        (Content, b"/b"),
        (Other, b"/c"),
        (Other, b"/d (No access)"),
    ];
    assert_eq!(verified(text), Ok(want));
    assert_eq!(verified(b""), Ok(Vec::new()));
    for bad in ["x", "??5??????  /b", "??5??????   b", "dpkg: error: /a b c"] {
        assert!(verified(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn the_sources_of_nsswitch() {
    let text = "# passwd: x\npasswd: files  systemd [!SUCCESS=return] ldap # sss\ngroup:\tfiles\n";
    assert_eq!(
        sources(text, "passwd"),
        Ok(vec!["files", "systemd", "ldap"])
    );
    assert_eq!(sources(text, "group"), Ok(vec!["files"]));
    let error = Err(ParseError("/etc/nsswitch.conf has an unexpected form"));
    for bad in [
        "",
        "passwd",
        "passwd:",
        "passwd: [a=b]",
        "passwd: files [a",
        "passwd: files]",
        "passwd: files\npasswd: ldap",
    ] {
        assert_eq!(sources(bad, "passwd"), error, "{bad:?}");
    }
}
