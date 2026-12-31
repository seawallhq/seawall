//! The package lists of dpkg.

use crate::common;

use std::fs;

use common::{Server, entry, sum};
use copy_rules::class::{Class, Word};

#[test]
fn debian_diversions() {
    let server = Server::new();
    server.package("first", &[("/usr/bin/tool", "first\n")], "");
    server.package("second", &[("/usr/bin/tool", "second\n")], "");
    server.package("local", &[("/usr/bin/man", "man\n")], "");
    server.file("/usr/bin/tool.first", "first\n");
    server.file("/usr/bin/man.REAL", "man\n");
    server.file("/usr/bin/man", "a wrapper\n");
    server.file(
        "/var/lib/dpkg/diversions",
        "/usr/bin/tool\n/usr/bin/tool.first\nsecond\n/usr/bin/man\n/usr/bin/man.REAL\n:\n",
    );
    let listing = server.listing("");
    for (path, class, word) in [
        ("/usr/bin/tool", Class::A, Some(Word::Same)),
        ("/usr/bin/tool.first", Class::A, Some(Word::Same)),
        ("/usr/bin/man.REAL", Class::A, Some(Word::Same)),
        ("/usr/bin/man", Class::F, None),
    ] {
        let entry = entry(&listing, path);
        assert_eq!((entry.class(), entry.word()), (class, word), "{path}");
    }
}

#[test]
fn debian_states() {
    for (state, flag, class) in [
        ("install ok installed", "", Class::A),
        ("hold ok triggers-pending", "", Class::A),
        ("deinstall ok config-files", "", Class::F),
        ("install ok unpacked", "", Class::F),
        ("install ok installed", " obsolete", Class::F),
        ("install ok installed", " remove-on-upgrade", Class::F),
    ] {
        let server = Server::new();
        server.package("shop", &[("/opt/my shop.conf", "a\n")], "");
        let status = "/var/lib/dpkg/status";
        let text = fs::read_to_string(server.at(status)).expect("the status");
        let paragraph = text.find("Package: shop").expect("the package");
        server.file(status, &text[..paragraph]);
        let conffile = format!(" /opt/my shop.conf {}{flag}", sum(b"a\n"));
        server.status("shop", state, &conffile);
        let listing = server.listing("");
        let entry = entry(&listing, "/opt/my shop.conf");
        assert_eq!(entry.class(), class, "{state}{flag}");
    }
}

#[test]
fn debian_refuses_broken_lists() {
    const STATUS: &str = "/var/lib/dpkg/status";
    const DIVERSIONS: &str = "/var/lib/dpkg/diversions";
    const LIST: &str = "/var/lib/dpkg/info/base.list";
    let whole = "Package: base\nStatus: install ok installed\nArchitecture: amd64\n";
    let cases = [
        (STATUS, String::new()),
        (STATUS, whole.trim_end().to_string()),
        (STATUS, whole.replace("ok installed", "ok finished")),
        (STATUS, whole.replace("Status: install ok installed\n", "")),
        (STATUS, format!("{whole}no field\n")),
        (STATUS, format!("{whole}Conffiles:\n /etc/a.conf 0123\n")),
        (STATUS, format!("{whole}\n{whole}")),
        (
            STATUS,
            format!("{whole}\n{}", whole.replace("base", "gone")),
        ),
        (DIVERSIONS, "/a\n/b\n".to_string()),
        (DIVERSIONS, "/a\n/b\nbase".to_string()),
        (LIST, "/.\n/usr".to_string()),
        (LIST, "/.\nusr/share\n".to_string()),
        (LIST, String::new()),
        ("/var/lib/dpkg/updates/0001", "Package: base\n".to_string()),
    ];
    for (path, text) in cases {
        let server = Server::new();
        assert!(server.read("").is_ok());
        server.file(path, &text);
        assert!(server.read("").is_err(), "{path}: {text}");
    }
    for path in [STATUS, DIVERSIONS, LIST] {
        let server = Server::new();
        fs::remove_file(server.at(path)).expect("a file");
        assert!(server.read("").is_err(), "{path} is missing");
    }
}
