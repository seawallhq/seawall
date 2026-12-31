//! The class of each path of a made-up server.

use crate::common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::{Server, entry, private_key, problems, rules};
use copy_rules::class::{Class, Reason, Word};
use copy_rules::look::Count;
use copy_rules::tree::Problem;
use nix::sys::stat::Mode;
use nix::unistd::mkfifo;

#[path = "../../cli/tests/support/skip.rs"]
mod skip;

const APP: &str = "folders = [\"/srv/app\"]\n";

#[test]
fn each_path_has_its_class() {
    let server = Server::new();
    server.package(
        "shop",
        &[
            ("/etc/nginx/mime.types", "types\n"),
            ("/etc/nginx/nginx.conf", "worker\n"),
            ("/srv/app/packaged.php", "code\n"),
            ("/usr/share/shop/example.key", "sample\n"),
            ("/usr/share/shop/run.php", "code\n"),
            ("/var/cache/shop/list", "list\n"),
        ],
        "",
    );
    for path in [
        "/etc/security/opasswd",
        "/etc/shadow-",
        "/etc/ssl/private/web.pem",
        "/etc/unknown.conf",
        "/home/anna/letter.txt",
        "/opt/stray.php",
        "/opt/tool.ini",
        "/opt/tool.sh",
        "/srv/app/.env.local",
        "/srv/app/.git/config.php",
        "/srv/app/.ssh/config",
        "/srv/app/bad\nname.php",
        "/srv/app/index.php",
        "/srv/app/libx.so.1",
        "/srv/app/list.csv",
        "/srv/app/lists/list.csv",
        "/srv/app/old/PG_VERSION",
        "/srv/app/old/dump.php",
        "/srv/app/server.key",
        "/srv/app/shop.service",
        "/srv/app/uploads/a.csv",
        "/srv/app/uploads/a.php",
        "/srv/app/what",
        "/srv/storage/app/run.php",
        "/tmp/not-entered",
        "/var/lib/mysql/ibdata1",
        "/var/lib/mysql/shop/a.php",
    ] {
        server.file(path, "text\n");
    }
    server.link("/etc/nginx/enabled", "nginx.conf");
    server.link("/srv/app/current", "index.php");
    mkfifo(&server.at("/srv/app/x.php"), Mode::S_IRWXU).expect("a pipe");
    let listing = server.listing(
        "folders = [\"/srv/app\", \"/srv/storage/app\"]\n\
         files = [\"/opt/tool.ini\", \"/opt/tool.sh\", \"/srv/app/uploads/a.php\"]\n\
         also = [{ folder = \"/srv/app/lists\", kinds = [\".csv\"] },\n\
                 { folder = \"/srv/app/uploads\", kinds = [\".csv\"] }]\n",
    );
    let expected = "
A /
F /etc
B /etc/nginx
B /etc/nginx/enabled
A /etc/nginx/mime.types
B /etc/nginx/nginx.conf
F /etc/security
C /etc/security/opasswd
C /etc/shadow-
F /etc/ssl
C /etc/ssl/private
C /etc/ssl/private/web.pem
F /etc/unknown.conf
E /home
E /home/anna
E /home/anna/letter.txt
F /opt
F /opt/stray.php
B /opt/tool.ini
D /opt/tool.sh
F /srv
D /srv/app
D /srv/app/.env.local
E /srv/app/.git
E /srv/app/.git/config.php
C /srv/app/.ssh
C /srv/app/.ssh/config
F /srv/app/bad\\nname.php
D /srv/app/current
D /srv/app/index.php
F /srv/app/libx.so.1
E /srv/app/list.csv
D /srv/app/lists
D /srv/app/lists/list.csv
E /srv/app/old
E /srv/app/old/PG_VERSION
E /srv/app/old/dump.php
D /srv/app/packaged.php
C /srv/app/server.key
F /srv/app/shop.service
E /srv/app/uploads
E /srv/app/uploads/a.csv
D /srv/app/uploads/a.php
F /srv/app/what
F /srv/app/x.php
F /srv/storage
D /srv/storage/app
D /srv/storage/app/run.php
F /tmp
F /usr
F /usr/share
F /usr/share/base
A /usr/share/base/readme
F /usr/share/shop
A /usr/share/shop/example.key
A /usr/share/shop/run.php
F /var
E /var/cache
E /var/cache/shop
A /var/cache/shop/list
F /var/lib
F /var/lib/dpkg
F /var/lib/dpkg/diversions
F /var/lib/dpkg/info
F /var/lib/dpkg/info/base.list
F /var/lib/dpkg/info/base.md5sums
F /var/lib/dpkg/info/shop.list
F /var/lib/dpkg/info/shop.md5sums
F /var/lib/dpkg/status
F /var/lib/dpkg/updates
E /var/lib/mysql
E /var/lib/mysql/ibdata1
E /var/lib/mysql/shop
E /var/lib/mysql/shop/a.php
";
    let mut found: Vec<String> = listing
        .entries()
        .iter()
        .map(|e| {
            let path = e.path().display().to_string().replace('\n', "\\n");
            format!("{:?} {path}", e.class())
        })
        .collect();
    let mut expected: Vec<&str> = expected.trim().lines().collect();
    // Sorted as text on both sides, because a tree sorts by the parts of a path.
    found.sort();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn content_takes_away() {
    let server = Server::new();
    let key = private_key();
    server.file("/srv/app/key.php", format!("<?php\n$a = '\n{key}';\n"));
    let wide: Vec<u8> = key.bytes().flat_map(|byte| [byte, 0]).collect();
    server.file("/srv/app/wide.ini", wide);
    server.file("/etc/nginx/key.conf", &key);
    server.file("/srv/app/named.sh", &key);
    server.file("/srv/app/program.sh", b"\x7fELF...");
    server.file("/srv/app/named", b"\x7fELF...");
    // A PKCS#8 key and an encrypted one, a Java key store, and a certificate, which is no key.
    let zeros = [0; 32];
    let der = |start: &[u8]| [start, &zeros].concat();
    server.file(
        "/srv/app/der.php",
        der(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"),
    );
    server.file(
        "/srv/app/locked.php",
        der(b"\x30\x29\x30\x05\x06\x03\x2b\x65\x70\x04\x20"),
    );
    server.file("/srv/app/store.php", der(b"\xfe\xed\xfe\xed\0\0\0\x02"));
    server.file(
        "/srv/app/cert.php",
        der(b"\x30\x81\x25\x30\x03\x02\x01\x02\x30\x20"),
    );
    // Settings of a WireGuard network with its key, with the file of the key, and without one.
    let netdev = |name: &str, line: &str| {
        let text = format!("[NetDev]\nKind=wireguard\n[WireGuard]\n{line}");
        server.file(&format!("/etc/systemd/network/{name}.netdev"), text);
    };
    netdev(
        "key",
        &format!("PrivateKey={}=\n", &"aZ7+/".repeat(9)[..43]),
    );
    netdev("key-file", "PrivateKeyFile=/etc/wireguard/made-up\n");
    netdev("no-key", "ListenPort=51820\n");
    // Lists of names and password hashes, and a program and a settings file, which are none.
    let hash = "$6$salt$madeupmadeup";
    server.file("/srv/app/users", format!("# made up\nanna:{hash}:1:0:::\n"));
    server.file("/srv/app/locked.ini", format!("anna:!{hash}\r\n"));
    server.file("/srv/app/old/logins.bak", "anna:{SHA}bWFkZSB1cA==\n");
    server.file(
        "/srv/app/web.ini",
        "anna:pbkdf2:sha256:600000$salt$madeup\n",
    );
    let database = format!("anna:md5{}\n", "89ab".repeat(8));
    server.file("/srv/app/database.ini", database);
    server.file(
        "/srv/app/money.php",
        "$a = $b ? $c:$d$e;\ncase A:$total$currency\nhash:{sha256:1}\nreplace(a, \"$1:$2$30$4000000\");\nlink:{base}/shop/index\nlink:{sha ? a : b}/shop/index\nlink:{md5}/shop\ntext:pay now$total$net$currency\npath:{shared}/shop/index\ncase B:$total$net$currency; break;\nfastcgi_cache_key \"$scheme:$host$uri$args\";\nnote:{a longer text of more than 32 signs}$total$net$currency\n",
    );
    server.file("/srv/app/value.yml", format!("password: {hash}\n"));
    // One list for each other form of a hash, and one of two bytes for each letter.
    let digits = "89ab".repeat(8);
    let lists = [
        (
            "blowfish",
            "{BLF-CRYPT}$2y$05$madeupmadeupmadeup".to_string(),
        ),
        ("des", "{CRYPT}madeupmadeup1".to_string()),
        ("cram", format!("{{CRAM-MD5}}{digits}")),
        ("scram", "{SCRAM}4096,bWFkZQ==,dXA=".to_string()),
        ("argon", "{ARGON2.b64}bWFkZSB1cA==".to_string()),
        ("pbkdf", "{PBKDF2}10000$madeup$madeup".to_string()),
        ("in-mark", format!("{{CRYPT}}!{hash}")),
        ("before-mark", "!{SSHA}bWFkZSB1cA==".to_string()),
        ("star", format!("*{hash}")),
        ("solaris", "$md5,rounds=904$salt$$madeup".to_string()),
        (
            "argon-word",
            "argon2$argon2id$v=19$m=8,t=1,p=1$salt$madeup".to_string(),
        ),
        (
            "bcrypt-word",
            "bcrypt_sha256$$2b$12$madeupmadeupmadeup".to_string(),
        ),
        ("mysql", format!("*{}", "89ab".repeat(10))),
        ("argon2d", "{ARGON2D}madeupmadeup".to_string()),
        ("argon2i", "{ARGON2I}madeupmadeup".to_string()),
        ("argon2id", "{ARGON2ID}madeupmadeup".to_string()),
        ("bcrypt", "{BCRYPT}madeupmadeup".to_string()),
        ("scrypt", "{SCRYPT}madeupmadeup".to_string()),
        ("smd5", "{SMD5}madeupmadeup".to_string()),
        ("ssha512", "{SSHA512_HEX}madeupmadeup".to_string()),
        ("issha", "{x-issha, 1024}madeupmadeup".to_string()),
        ("at", "{pbkdf2@SpringSecurity_v5_8}madeupmadeup".to_string()),
        ("two-names", "{ldap}{SSHA}bWFkZSB1cA==".to_string()),
        ("two-other-names", format!("{{ldap}}{{my+scheme}}{hash}")),
        ("names-and-marks", format!("!{{ldap}}!{{CRYPT}}!{hash}")),
        ("scheme-mark", "{SSHA}!bWFkZSB1cA==".to_string()),
        ("rounds-quote", "$md5,rounds=904$salt$$madeup\"".to_string()),
        ("other-signs", format!("{{my+scheme}}{hash}")),
        // What can follow a hash up to the end of the line.
        ("quote", format!("{hash}\"")),
        ("single-quote", format!("{hash}'")),
        ("semicolon", format!("{hash};")),
        ("tail", format!("{hash}\" ] , }} ;")),
    ];
    for (name, hash) in &lists {
        server.file(
            &format!("/srv/app/lists/{name}.ini"),
            format!("anna:{hash}\n"),
        );
    }
    // The names between two `$` that count before a quote.
    let ids = [
        "1",
        "2",
        "2a",
        "2b",
        "2x",
        "2y",
        "3",
        "5",
        "6",
        "7",
        "apr1",
        "argon2d",
        "argon2i",
        "argon2id",
        "bcrypt-sha256",
        "gy",
        "H",
        "md5",
        "P",
        "pbkdf2",
        "pbkdf2-sha256",
        "pbkdf2-sha512",
        "S",
        "scrypt",
        "sha1",
        "y",
    ];
    for id in ids {
        let line = format!("- \"anna:${id}$salt$madeupmadeup\"\n");
        server.file(&format!("/srv/app/ids/{id}.ini"), line);
    }
    let wide: Vec<u8> = format!("anna:{hash}\n")
        .bytes()
        .flat_map(|byte| [byte, 0])
        .collect();
    server.file("/srv/app/lists/wide.ini", wide);
    // One file for each other form of a key.
    let keys = [
        (
            "bind",
            b"Private-key-format: v1.3\nAlgorithm: 13\n".to_vec(),
        ),
        ("age", b"# made up\nAGE-SECRET-KEY-1MADEUP\n".to_vec()),
        (
            "tor",
            b"== ed25519v1-secret: type0 ==\0\0\0made up".to_vec(),
        ),
        ("keepass", b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5".to_vec()),
        ("jceks", b"\xce\xce\xce\xce\0\0\0\x02".to_vec()),
        ("sec1", der(b"\x30\x25\x02\x01\x01\x04\x20")),
        ("pkcs12", der(b"\x30\x25\x02\x01\x03\x30\x20")),
    ];
    for (name, content) in &keys {
        server.file(&format!("/srv/app/keys/{name}.ini"), content);
    }
    let large = fs::File::create(server.at("/srv/app/large.sql")).expect("a file");
    large.set_len((32 << 20) + 1).expect("a length");
    server.file("/etc/shadow", "anna:made up\n");
    server.file("/var/lib/mysql/a.frm", "rows\n");
    let link = |from: &str, to: &str| fs::hard_link(server.at(from), server.at(to)).expect("link");
    link("/etc/shadow", "/srv/app/shadow.php");
    link("/var/lib/mysql/a.frm", "/srv/app/rows.php");
    let files = "files = [\"/srv/app/large.sql\", \"/srv/app/named\", \"/srv/app/named.sh\", \"/srv/app/users\"]\n\
        also = [{ folder = \"/srv/app/old\", kinds = [\".bak\"] }]\n";
    let listing = server.listing(&format!("{APP}{files}"));
    for (path, class, reason) in [
        ("/srv/app/key.php", Class::C, Reason::PrivateKey),
        ("/srv/app/wide.ini", Class::C, Reason::PrivateKey),
        ("/etc/nginx/key.conf", Class::C, Reason::PrivateKey),
        ("/srv/app/named.sh", Class::C, Reason::PrivateKey),
        ("/srv/app/der.php", Class::C, Reason::PrivateKey),
        ("/srv/app/locked.php", Class::C, Reason::PrivateKey),
        ("/srv/app/store.php", Class::C, Reason::PrivateKey),
        ("/srv/app/cert.php", Class::D, Reason::NamedFolder),
        (
            "/etc/systemd/network/key.netdev",
            Class::C,
            Reason::PrivateKey,
        ),
        (
            "/etc/systemd/network/key-file.netdev",
            Class::B,
            Reason::Settings,
        ),
        (
            "/etc/systemd/network/no-key.netdev",
            Class::B,
            Reason::Settings,
        ),
        ("/srv/app/users", Class::C, Reason::PasswordHash),
        ("/srv/app/locked.ini", Class::C, Reason::PasswordHash),
        ("/srv/app/old/logins.bak", Class::C, Reason::PasswordHash),
        ("/srv/app/web.ini", Class::C, Reason::PasswordHash),
        ("/srv/app/database.ini", Class::C, Reason::PasswordHash),
        ("/srv/app/money.php", Class::D, Reason::NamedFolder),
        ("/srv/app/value.yml", Class::D, Reason::NamedFolder),
        ("/srv/app/program.sh", Class::F, Reason::Compiled),
        ("/srv/app/named", Class::D, Reason::NamedFile),
        ("/srv/app/large.sql", Class::F, Reason::TooLarge),
        ("/srv/app/shadow.php", Class::C, Reason::LinkedSecret),
        ("/srv/app/rows.php", Class::E, Reason::LinkedDatabase),
    ] {
        let entry = entry(&listing, path);
        assert_eq!((entry.class(), entry.reason()), (class, reason), "{path}");
    }
    let lists = lists.iter().map(|(name, _)| *name).chain(["wide"]);
    let lists = lists.map(|name| format!("lists/{name}"));
    let lists = lists.chain(ids.map(|id| format!("ids/{id}")));
    let lists = lists.map(|name| (name, Reason::PasswordHash));
    let keys = keys
        .iter()
        .map(|(name, _)| (format!("keys/{name}"), Reason::PrivateKey));
    let mut wrong = Vec::new();
    for (name, reason) in lists.chain(keys) {
        let entry = entry(&listing, &format!("/srv/app/{name}.ini"));
        if (entry.class(), entry.reason()) != (Class::C, reason) {
            wrong.push(format!("{name}: {:?}, {:?}", entry.class(), entry.reason()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn links() {
    let server = Server::new();
    server.file("/etc/shadow", "anna:made up\n");
    server.file("/srv/app/a.php", "code\n");
    for (path, target, class, of_target) in [
        (
            "/etc/systemd/system/a.service",
            "/dev/null",
            Class::B,
            Class::F,
        ),
        ("/srv/app/hashes.php", "/etc/shadow", Class::D, Class::C),
        // The name of the link says that the file is a key, so the file is one too.
        ("/srv/app/server.key", "../app/./a.php", Class::D, Class::C),
        ("/srv/app/gone", "/home/anna/a.php", Class::D, Class::E),
        (
            "/etc/letsencrypt/live/web/privkey.pem",
            "../../archive/web/privkey1.pem",
            Class::B,
            Class::C,
        ),
        ("/opt/app", "/srv/app", Class::F, Class::D),
    ] {
        server.link(path, target);
        let listing = server.listing(APP);
        let entry = entry(&listing, path);
        assert_eq!(entry.class(), class, "{path}");
        assert_eq!(entry.target(), Some(of_target), "{path}");
        assert!(!format!("{entry:?}").contains(target), "{path}");
    }
}

/// A link moves a place with a guard to another folder, and the rules name the other folder.
#[test]
fn moved_places_keep_their_class() {
    type Links<'a> = &'a [(&'a str, &'a str)];
    let cases: [(Links, &str, Class); 18] = [
        (
            &[("/home", "data/home")],
            "/data/home/anna/app/a.php",
            Class::E,
        ),
        (
            &[
                ("/var/backups", "/data/backups"),
                ("/data/backups", "../disk/backups"),
            ],
            "/disk/backups/shadow.bak",
            Class::C,
        ),
        (
            &[("/var/lib/redis", "/data/redis")],
            "/data/redis/a.php",
            Class::E,
        ),
        // A folder in the middle of the target is a link.
        (
            &[("/var/backups", "/data/backups"), ("/data", "/mnt/disk")],
            "/mnt/disk/backups/shadow.bak",
            Class::C,
        ),
        (
            &[("/home/anna", "/srv/people/anna")],
            "/srv/people/anna/app/a.php",
            Class::E,
        ),
        // A link in a place with a guard.
        (
            &[("/etc/shadow-", "/disk/hashes/a.php")],
            "/disk/hashes/a.php",
            Class::C,
        ),
        (
            &[("/srv/bob/.ssh", "/srv/keys")],
            "/srv/keys/a.php",
            Class::C,
        ),
        (
            &[("/var/lib/mysql/shop", "/disk/shop")],
            "/disk/shop/a.php",
            Class::E,
        ),
        (
            &[("/var/lib/mysql/bad\nname", "/disk/shop")],
            "/disk/shop/a.php",
            Class::E,
        ),
        (
            &[("/marked/pg_wal", "/disk/wal")],
            "/disk/wal/a.php",
            Class::E,
        ),
        // A link in a place that a link moved.
        (
            &[
                ("/var/lib/mysql", "/data/mysql"),
                ("/data/mysql/shop", "/disk/shop"),
            ],
            "/disk/shop/a.php",
            Class::E,
        ),
        // The name of the link says that the file is a secret.
        (
            &[("/root/.pgpass", "/disk/word.php")],
            "/disk/word.php",
            Class::C,
        ),
        (
            &[("/root/.aws", "/disk/aws")],
            "/disk/aws/credentials",
            Class::C,
        ),
        (
            &[("/etc/ssh", "/disk/ssh")],
            "/disk/ssh/ssh_host_a",
            Class::C,
        ),
        // A deeper link in a home moves no home, but a secret store in it moves.
        (
            &[("/home/anna/.ssh", "/srv/keys")],
            "/srv/keys/a.php",
            Class::C,
        ),
        // A folder above a place that is never copied.
        (
            &[("/var/lib/systemd", "/data/systemd")],
            "/data/systemd/coredump/a.php",
            Class::F,
        ),
        // These two move nothing: a link from a home to a program, and a circle.
        (
            &[("/home/anna/disk", "/"), ("/home/anna/www", "/srv/app")],
            "/srv/app/a.php",
            Class::D,
        ),
        (
            &[("/var/lib/redis", "/data/a"), ("/data/a", "/var/lib/redis")],
            "/srv/app/a.php",
            Class::D,
        ),
    ];
    let mut wrong = Vec::new();
    for (links, file, class) in cases {
        let server = Server::new();
        server.file("/marked/PG_VERSION", "17\n");
        server.file(file, "text\n");
        for (from, to) in links {
            server.link(from, to);
        }
        let (folder, _) = file.rsplit_once('/').expect("a folder");
        for rules in [
            format!("files = [\"{file}\"]"),
            format!("folders = [\"{folder}\"]"),
        ] {
            let listing = server.listing(&rules);
            let left = entry(&listing, file).class();
            if left != class && (file.ends_with(".php") || rules.starts_with("files")) {
                wrong.push(format!("{links:?} {rules}: {left:?}"));
            }
            let look = format!("{:?}", listing.look());
            if look.contains("anna") {
                wrong.push(format!("{links:?} {rules}: {look}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn words() {
    let read = |password: &str| {
        let server = Server::new();
        let default = "password = changeme\n";
        server.package(
            "shop",
            &[
                ("/usr/share/shop/shop.ini", default),
                ("/usr/lib/systemd/system/shop.service", default),
                ("/usr/share/shop/config.php", default),
                ("/usr/share/shop/pin.txt", default),
                ("/usr/share/shop/plain.txt", default),
                ("/usr/share/shop/one.txt", default),
                ("/usr/share/shop/other.txt", default),
                ("/etc/shop/list", default),
                ("/etc/shop.list", default),
                ("/usr/share/shop/run.php", "code\n"),
                ("/usr/share/shop/edited.php", "code\n"),
                ("/usr/share/shop/form.php", "code\n"),
                ("/usr/share/shop/table", default),
                ("/usr/share/shop/defaults.json", default),
                ("/usr/share/shop/app.conf.default", default),
                ("/usr/share/shop/settings.local.php", default),
            ],
            &format!(" /usr/share/shop/table {}", common::sum(default.as_bytes())),
        );
        for path in [
            "/usr/share/shop/shop.ini",
            "/usr/lib/systemd/system/shop.service",
            "/usr/share/shop/config.php",
            "/usr/share/shop/pin.txt",
            "/usr/share/shop/plain.txt",
            "/usr/share/shop/one.txt",
            "/usr/share/shop/other.txt",
            "/etc/shop/list",
            "/etc/shop.list",
            "/usr/share/shop/table",
            "/usr/share/shop/defaults.json",
            "/usr/share/shop/app.conf.default",
            "/usr/share/shop/settings.local.php",
        ] {
            server.file(path, format!("password = {password}\n"));
        }
        server.file("/usr/share/shop/edited.php", "other\n");
        let sums = "/var/lib/dpkg/info/shop.md5sums";
        let text = fs::read_to_string(server.at(sums)).expect("the sums");
        let line = "usr/share/shop/form.php";
        server.file(sums, text.replace(line, &format!("./{line}")));
        server.package("bare", &[("/usr/share/bare/run.php", "code\n")], "");
        fs::remove_file(server.at("/var/lib/dpkg/info/bare.md5sums")).expect("the sums");
        server.link("/usr/share/bare/link", "run.php");
        server.add("/var/lib/dpkg/info/bare.list", "/usr/share/bare/link\n");
        server.listing(
            r#"
secret_at = [{ file = "/usr/share/shop/pin.txt", key = "password" }]
not_secret = [{ file = "/usr/share/shop/plain.txt", key = "password", value = "changeme" }]
pair = [[{ file = "/usr/share/shop/one.txt", key = "password" }, { file = "/usr/share/shop/other.txt", key = "password" }]]
"#,
        )
    };
    // The default of the package, then another value.
    let listing = read("changeme");
    assert_eq!(listing, read("48213377"));
    for (path, word) in [
        ("/usr/share/shop/shop.ini", Word::Judged),
        ("/usr/lib/systemd/system/shop.service", Word::Judged),
        ("/usr/share/shop/config.php", Word::Judged),
        ("/usr/share/shop/pin.txt", Word::Judged),
        ("/usr/share/shop/plain.txt", Word::Judged),
        ("/usr/share/shop/one.txt", Word::Judged),
        ("/usr/share/shop/other.txt", Word::Judged),
        ("/usr/share/shop/table", Word::Judged),
        ("/usr/share/shop/defaults.json", Word::Judged),
        ("/usr/share/shop/app.conf.default", Word::Judged),
        ("/usr/share/shop/settings.local.php", Word::Judged),
        ("/etc/shop.list", Word::Judged),
        ("/usr/share/shop/run.php", Word::Same),
        ("/usr/share/shop/edited.php", Word::Changed),
        ("/usr/share/shop/form.php", Word::Changed),
        ("/usr/share/bare/run.php", Word::Changed),
        ("/usr/share/bare/link", Word::Changed),
    ] {
        assert_eq!(entry(&listing, path).word(), Some(word), "{path}");
    }
}

#[test]
fn merged_folders() {
    let server = Server::new();
    server.package("shop", &[("/usr/lib/shop/run", "code\n")], "");
    let list = "/var/lib/dpkg/info/shop.list";
    server.file(list, "/.\n/lib\n/lib/shop/run\n");
    let sums = format!("{}  lib/shop/run\n", common::sum(b"code\n"));
    server.file("/var/lib/dpkg/info/shop.md5sums", sums);
    server.link("/lib", "usr/lib");
    server.link("/srv/run", "/lib/shop/run");
    let listing = server.listing("");
    let run = entry(&listing, "/usr/lib/shop/run");
    assert_eq!((run.class(), run.word()), (Class::A, Some(Word::Same)));
    assert_eq!(entry(&listing, "/lib").class(), Class::A);
    assert_eq!(entry(&listing, "/srv/run").target(), Some(Class::A));

    fs::remove_file(server.at("/lib")).expect("a link");
    server.folder("/lib");
    assert!(server.read("").is_err());
}

#[test]
fn unreadable_and_missing() {
    let server = Server::new();
    server.file("/srv/app/a.ini", "mode = 1\n");
    server.file("/data/app/a.php", "code\n");
    server.link("/srv/linked", "/data/app");
    server.file("/disk/backups/shadow.bak", "word\n");
    server.link("/var/backups", "/disk/backups");
    server.file(
        "/srv/app/key.ini",
        format!("pin = 1\npin = 2\n{}", private_key()),
    );
    server.file("/srv/app/users.ini", "anna:$6$salt$madeupmadeup\n");
    let keep =
        |file: &str, key: &str| format!("{APP}keep = [{{ file = \"{file}\", key = \"{key}\" }}]");
    for (rules, problem) in [
        (
            "folders = [\"/srv/none\"]".to_string(),
            Some(Problem::Missing),
        ),
        (
            "files = [\"/srv/none.php\"]".to_string(),
            Some(Problem::Missing),
        ),
        (
            format!("{APP}also = [{{ folder = \"/srv/app/none\", kinds = [\".csv\"] }}]"),
            Some(Problem::Missing),
        ),
        (
            "folders = [\"/srv/linked\"]".to_string(),
            Some(Problem::IsLink(Class::F)),
        ),
        (
            "files = [\"/srv/linked/a.php\"]".to_string(),
            Some(Problem::IsLink(Class::F)),
        ),
        (
            "files = [\"/srv/app\"]".to_string(),
            Some(Problem::OtherKind),
        ),
        // The report is the same whether the word stands in the file or not.
        (keep("/srv/app/a.ini", "mod"), None),
        (keep("/srv/app/a.ini", "mode"), None),
        (
            keep("/disk/backups/shadow.bak", "word"),
            Some(Problem::Stays),
        ),
        (
            keep("/disk/backups/shadow.bak", "other"),
            Some(Problem::Stays),
        ),
        // A file that stays because of its content is not read for a rule and gets no report.
        (keep("/srv/app/key.ini", "mode"), None),
        (keep("/srv/app/users.ini", "mode"), None),
        (
            "folders = [\"/srv/app\"]\nnot_secret = [{ file = \"/srv/app/key.ini\", key = \"pin\", value = \"1\" }]".to_string(),
            None,
        ),
        (
            "folders = [\"/srv/app\"]\nnot_secret = [{ file = \"/srv/app/a.ini\", value = \"none\" }]".to_string(),
            None,
        ),
    ] {
        let listing = server.listing(&rules);
        assert_eq!(problems(&listing), Vec::from_iter(problem), "{rules}");
    }
    for path in ["/srv/app/a.ini", "/srv/app"] {
        let mode = |mode| fs::set_permissions(server.at(path), fs::Permissions::from_mode(mode));
        mode(0o000).expect("a mode");
        let readable = fs::File::open(server.at(path)).is_ok();
        let result = server.read(APP);
        mode(0o755).expect("a mode");
        if readable {
            skip::skip("this user can read a file without any right");
            return;
        }
        assert!(result.is_err(), "{path}");
    }
}

#[test]
fn not_secret_twice() {
    let server = Server::new();
    let rule = |key: &str, value: &str| {
        format!(
            "folders = [\"/srv\"]\nnot_secret = [{{ file = \"/srv/a.ini\", {key}value = \"{value}\" }}]"
        )
    };
    for (text, rule, accepted) in [
        ("salt = a\n", rule("key = \"salt\", ", "a"), true),
        (
            "salt = a\nother_salt = b\n",
            rule("key = \"salt\", ", "a"),
            true,
        ),
        ("salt = a\nsalt = b\n", rule("key = \"salt\", ", "a"), false),
        (
            "salt = a\n# Salt: b\n",
            rule("key = \"salt\", ", "a"),
            false,
        ),
        (
            "[a]\nsalt = a\n[b]\nx.salt=b\n",
            rule("key = \"salt\", ", "a"),
            false,
        ),
        ("blue\n", rule("", "blue"), true),
        ("blue\nlightblue\n", rule("", "blue"), false),
        ("aaa\n", rule("", "aa"), false),
    ] {
        server.file("/srv/a.ini", text);
        assert_eq!(server.read(&rule).is_ok(), accepted, "{text}");
    }
}

#[test]
fn look_names_only_what_leaves() {
    let server = Server::new();
    let person = "/home/zacharias";
    for path in [
        "/home/zacharias/.ssh/id_ed25519",
        "/home/zacharias/.pgpass",
        "/home/zacharias/letter.zacharias",
        "/home/zacharias/app/run.php",
        "/home/zacharias/app/stays.key",
        "/srv/app/uploads/zacharias/photo.jpg",
        "/srv/app/secret-project.csv",
        "/srv/app/key-of-zacharias.php",
        "/var/lib/mysql/zacharias/a.ibd",
    ] {
        server.file(path, "text\n");
    }
    server.file("/srv/app/key-of-zacharias.php", private_key());
    let rules = rules("folders = [\"/srv/app\", \"/home/zacharias/app\"]");
    let rules = rules.for_server(&[format!("{person}/app")]).expect("rules");
    let look = || rules.read(server.root()).expect("a listing").look();
    let first = look();
    let paths: Vec<&str> = first.leaving.iter().map(|l| l.path.as_str()).collect();
    assert_eq!(
        paths,
        ["/home/zacharias/app/run.php"],
        "only the opened folder keeps its path"
    );
    let counts = format!("{:?}", first.counts);
    for hidden in ["zacharias", "project", "key-of"] {
        assert!(!counts.contains(hidden), "{counts}");
    }
    assert!(!format!("{first:?}").contains(&common::sum(b"text\n")));
    // The ending says which secret a person has.
    let secret = |count: &&Count| count.class == Class::C;
    assert!(first.counts.iter().any(|count| secret(&count)));
    assert!(
        first
            .counts
            .iter()
            .filter(secret)
            .all(|c| c.ending.is_none())
    );
    let home: u64 = first
        .counts
        .iter()
        .filter(|count| count.folder == "/home")
        .map(|count| count.number)
        .sum();
    assert_eq!(home, 4);
    server.file("/home/zacharias/letter.zacharias", "a longer text\n");
    server.file("/srv/app/secret-project.csv", "a longer text\n");
    assert_eq!(first, look());
}
