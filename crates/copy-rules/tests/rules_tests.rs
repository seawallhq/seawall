//! The form of `copy.toml`, its checks and its lines on the card.

use crate::common;

use common::rules;
use copy_rules::rules::{Rule, RuleError, Rules};
use protocol::release::Family;

fn error(lines: &str) -> RuleError {
    let text = format!("[[server]]\nname = \"web1\"\n{lines}");
    match Rules::parse(&text, Family::Debian) {
        Ok(_) => panic!("accepted: {lines}"),
        Err(error) => error,
    }
}

#[test]
fn rules_refused() {
    const HASH: &str = "$6$salt$madeup";
    let long = "x".repeat(33);
    let archive = |url: &str, key: &str| {
        format!(
            "archive = [{{ url = \"{url}\", suite = \"a\", components = [\"main\"], key = \"{key}\" }}]"
        )
    };
    let fingerprint = "89ab".repeat(10);
    let key = fingerprint.as_str();
    let cases: Vec<(String, &str)> = [
        // The form.
        ("folder = [\"/srv/app\"]", "unknown"),
        ("folders = [\"/srv/app\", \"/srv/app\"]", "twice"),
        ("folders = [\"\"]", "empty"),
        ("folders = [\"/srv/a\\u202Epp\"]", "cannot see"),
        ("[[server]]\nname = \"web2\"", "more than one server"),
        // Paths.
        ("folders = [\"srv/app\"]", "path starts"),
        ("folders = [\"/srv/../etc/ssh\"]", "path starts"),
        ("folders = [\"/srv//app\"]", "path starts"),
        ("files = [\"/lib/x.php\", \"/usr/lib/x.php\"]", "twice"),
        // A secret store in each kind of rule.
        ("folders = [\"/etc/ssl/private/web\"]", "secret store"),
        ("folders = [\"/etc\"]", "place that is never copied"),
        ("folders = [\"/etc/ssl\"]", "secret store"),
        ("folders = [\"/etc/security\"]", "secret store"),
        ("folders = [\"/srv/app/.ssh\"]", "secret store"),
        ("files = [\"/etc/shadow-\"]", "secret store"),
        ("files = [\"/etc/security/opasswd.old\"]", "secret store"),
        ("files = [\"/srv/app/server.key\"]", "secret store"),
        ("files = [\"/srv/app/.aws/credentials\"]", "secret store"),
        ("files = [\"/srv/app/release.keystore\"]", "secret store"),
        ("files = [\"/etc/dropbear/dropbear_rsa_host_key\"]", "secret store"),
        ("files = [\"/srv/app/htpasswd\"]", "secret store"),
        ("files = [\"/srv/app/.htpasswd.bak\"]", "secret store"),
        ("files = [\"/srv/app/htdigest\"]", "secret store"),
        ("files = [\"/srv/chroot/etc/shadow\"]", "secret store"),
        ("files = [\"/etc/bind/keys/Kexample.+013+1.private\"]", "secret store"),
        ("files = [\"/etc/wireguard/privatekey\"]", "secret store"),
        ("files = [\"/srv/app/wireguard-privatekey\"]", "secret store"),
        ("keep = [{ file = \"/etc/gshadow\", key = \"a\" }]", "secret store"),
        ("secret_at = [{ file = \"/root/.pgpass\", key = \"a\" }]", "secret store"),
        ("not_secret = [{ file = \"/etc/shadow\", key = \"a\", value = \"b\" }]", "secret store"),
        (
            "pair = [[{ file = \"/srv/a.ini\", key = \"a\" }, { file = \"/etc/shadow\", key = \"a\" }]]",
            "secret store",
        ),
        ("also = [{ folder = \"/etc/ssl/private\", kinds = [\".csv\"] }]", "secret store"),
        // Databases and places that are never copied.
        ("files = [\"/var/lib/mysql/mysql/global_priv.MAD\"]", "database"),
        ("folders = [\"/var/lib/postgresql/17/main\"]", "database"),
        ("folders = [\"/var/lib\"]", "never copied"),
        ("files = [\"/run/shop/token\"]", "never copied"),
        ("files = [\"/etc/seawall-target/approvers\"]", "never copied"),
        ("files = [\"/srv/app/core.1234\"]", "never copied"),
        ("folders = [\"/\"]", "never copied"),
        ("folders = [\"/home\"]", "not /home itself"),
        // Kinds.
        (
            "folders = [\"/srv/app\"]\nalso = [{ folder = \"/srv\", kinds = [\".csv\"] }]",
            "no line folders",
        ),
        (
            "folders = [\"/srv/app\"]\nalso = [{ folder = \"/srv/app\", kinds = [\"csv\"] }]",
            "a kind is a dot",
        ),
        (
            "folders = [\"/srv/app\"]\nalso = [{ folder = \"/srv/app\", kinds = [\".key\"] }]",
            "kind is a secret",
        ),
        (
            "folders = [\"/srv/app\"]\nalso = [{ folder = \"/srv/app\", kinds = [\".htdigest\"] }]",
            "kind is a secret",
        ),
        (
            "folders = [\"/srv/app\"]\nalso = [{ folder = \"/srv/app\", kinds = [\".so\"] }]",
            "compiled",
        ),
        // Addresses and names.
        ("own = [\"0.0.0.0/0\"]", "own holds"),
        ("own = [\"192.0.2.1/24\"]", "own holds"),
        ("own = [\"192.0.2\"]", "own holds"),
        ("own = [\"192.0.2.1\", \"192.0.2.1/32\"]", "twice"),
        ("keep_name = [\"-shop\"]", "account name"),
        ("keep_name = [\"sh$op\"]", "account name"),
        // Values.
        ("not_secret = [{ file = \"/srv/a.ini\", key = \"a\" }]", "needs the value"),
        ("not_secret = [{ file = \"/srv/a.ini\", value = \"\" }]", "a key or a value"),
        (
            "keep = [{ file = \"/srv/a.ini\", key = \"a\" }]\nsecret_at = [{ file = \"/srv/a.ini\", key = \"a\" }]",
            "one place stands twice",
        ),
        (
            "not_secret = [{ file = \"/srv/a\", value = \"blue\" }, { file = \"/srv/a\", value = \"blue\" }]",
            "a rule stands twice",
        ),
        (
            "not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"b\" }]\npair = [[{ file = \"/srv/a.ini\", key = \"a\" }, { file = \"/srv/b.ini\", key = \"a\" }]]",
            "stays readable",
        ),
        (
            "keep = [{ file = \"/srv/b.ini\", key = \"a\" }]\npair = [[{ file = \"/srv/a.ini\", key = \"a\" }, { file = \"/srv/b.ini\", key = \"a\" }]]",
            "stays readable",
        ),
        // One value for each form of a password hash. The first name is on the list, the second is not.
        ("not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"$y$madeupmadeup\" }]", "password hash"),
        ("not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"$other$salt$Madeupmadeup\" }]", "password hash"),
        ("not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"scrypt:32768:8:1$salt$madeup\" }]", "password hash"),
        ("not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"*0123456789abcdef0123456789abcdef01234567\" }]", "password hash"),
        ("not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"md50123456789abcdef0123456789abcdef\" }]", "password hash"),
        (
            "pair = [[{ file = \"/srv/a.ini\", key = \"a\" }, { file = \"/srv/a.ini\", key = \"a\" }]]",
            "two places",
        ),
    ]
    .into_iter()
    .map(|(lines, reason)| (lines.to_string(), reason))
    .chain([
        (format!("keep_name = [\"{long}\"]"), "account name"),
        (
            format!("not_secret = [{{ file = \"/srv/a.ini\", key = \"a\", value = \"{HASH}\" }}]"),
            "password hash",
        ),
        (
            format!(
                "not_secret = [{{ file = \"/srv/a.ini\", key = \"a\", value = '''{}''' }}]",
                common::private_key()
            ),
            "private key",
        ),
        (
            "not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"{CRAM-MD5}madeupmadeup\" }]".to_string(),
            "password hash",
        ),
        (
            "not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"anna:{CRAM-MD5}madeupmadeup\" }]".to_string(),
            "password hash",
        ),
        (
            "not_secret = [{ file = \"/srv/a.ini\", key = \"a\", value = \"AGE-SECRET-KEY-1MADEUP\" }]".to_string(),
            "private key",
        ),
        (archive("http://deb.example.net", key), "https"),
        (archive("https://me:pass@deb.example.net", key), "https"),
        (archive("https://deb.example.net", "89abcdef"), "fingerprint"),
        (format!("#{}", "x".repeat(256 << 10)), "256 KiB"),
    ])
    .collect();
    for (lines, reason) in cases {
        let error = error(&lines);
        assert!(error.reason.contains(reason), "{lines}: {error}");
    }
    // The error names the line and quotes nothing.
    let error = error("own = [\n\"192.0.2.1\",\n\"secret-word\",\n]");
    assert_eq!(error.line, Some(5));
    assert!(!error.to_string().contains("secret-word"));
}

#[test]
fn rules_accepted() {
    let value = |value: &str| {
        format!("not_secret = [{{ file = \"/srv/a.ini\", key = \"a\", value = \"{value}\" }}]")
    };
    let place = |file: &str| format!("{{ file = \"{file}\", key = \"a\" }}");
    let (one, other) = (place("/srv/a.ini"), place("/srv/b.ini"));
    for lines in [
        // Variables and placeholders are no password hash.
        value("$scheme$proxy_host$request_uri"),
        value("cache:$scheme$proxy_host$request_uri"),
        value("$1$2"),
        value("$scheme://$host:8443/index"),
        value("/srv/{shared}/x"),
        // A text without keys can hold more than one value.
        "not_secret = [{ file = \"/srv/a\", value = \"blue\" }, { file = \"/srv/a\", value = \"green\" }]"
            .to_string(),
        format!("secret_at = [{one}]\npair = [[{one}, {other}]]"),
    ] {
        assert!(!rules(&lines).lines().is_empty(), "{lines}");
    }
}

#[test]
fn home_needs_root() {
    let folder = "folders = [\"/home/anna/app\"]";
    let file = "files = [\"/home/anna/app/a.php\"]";
    let secret = "secret_at = [{ file = \"/home/anna/app/a.txt\", key = \"a\" }]";
    let pair = "pair = [[{ file = \"/srv/a.txt\", key = \"a\" }, { file = \"/home/anna/app/a.txt\", key = \"a\" }]]";
    // The parse sorts the two places of a pair.
    let after = "pair = [[{ file = \"/etc/app/a.txt\", key = \"a\" }, { file = \"/home/anna/app/a.txt\", key = \"a\" }]]";
    let cases: [(&str, &[&str], bool); 15] = [
        (folder, &[], false),
        (folder, &["/home/anna/app2"], false),
        (folder, &["/home/anna/app/lib"], false),
        (folder, &["/home"], false),
        (folder, &["/"], false),
        (folder, &["/home/anna/../anna"], false),
        (file, &[], false),
        (folder, &["/home/anna/app"], true),
        (file, &["/home/anna"], true),
        (secret, &[], false),
        (secret, &["/home/anna/app"], true),
        (pair, &[], false),
        (pair, &["/home/anna/app"], true),
        (after, &[], false),
        ("folders = [\"/srv/app\"]", &[], true),
    ];
    for (lines, shown, accepted) in cases {
        let result = rules(lines).for_server(shown);
        assert_eq!(result.is_ok(), accepted, "{lines} {shown:?}");
    }
}

#[test]
fn card_has_every_line() {
    let fingerprint = "89ab".repeat(10);
    let long = format!("/srv/{}", "long/".repeat(80) + "end");
    let text = format!(
        r#"
folders = ["/srv/app", "/home/anna/app", "{long}"]
files = ["/opt/tool/run", "/home/anna/run"]
also = [{{ folder = "/srv/app/lists", kinds = [".csv"] }}]
own = ["192.0.2.0/24", "2001:db8::1"]
keep_name = ["shop"]
keep = [{{ file = "/srv/app/a.ini", key = "mode" }}]
secret_at = [{{ file = "/srv/app/a.ini", key = "pin" }}]
not_secret = [
  {{ file = "/srv/app/a.ini", key = "salt", value = "a \"b\" " }},
  {{ file = "/srv/app/b.ini", key = "token", value = "" }},
  {{ file = "/srv/app/word", value = "blue" }},
]
pair = [[{{ file = "/srv/app/z.ini", key = "one" }}, {{ file = "/srv/app/c.ini", key = "two" }}]]
archive = [{{ url = "https://deb.example.net/shop", suite = "stable", components = ["main", "extra"], key = "{fingerprint}" }}]
"#
    );
    let shown = fingerprint.to_uppercase();
    let long_line = format!("folder \"{long}\": program code and settings in it leave");
    let expected = [
        r#"folder "/srv/app": program code and settings in it leave"#,
        r#"HOME FOLDER "/home/anna/app": program code and settings in it leave, and root on the server has to open it too"#,
        &long_line,
        r#"file "/opt/tool/run" leaves"#,
        r#"FILE IN A HOME FOLDER "/home/anna/run" leaves, and root on the server has to open it too"#,
        r#"all files of the kind ".csv" in "/srv/app/lists" leave"#,
        "own address 192.0.2.0/24 stays readable",
        "own address 2001:db8::1/128 stays readable",
        r#"account name "shop" stays readable"#,
        r#"value kept as it is: "/srv/app/a.ini", key "mode""#,
        r#"place for a secret: "/srv/app/a.ini", key "pin""#,
        r#"NO SECRET, stays readable: "/srv/app/a.ini", key "salt", value "a \"b\" ""#,
        r#"NO SECRET, stays readable: "/srv/app/b.ini", key "token", value empty"#,
        r#"NO SECRET, stays readable: "/srv/app/word", no key, value "blue""#,
        r#"one secret at two places: "/srv/app/c.ini", key "two" and "/srv/app/z.ini", key "one""#,
        r#"package archive "https://deb.example.net/shop", suite "stable", components "main extra", trusted with the key FINGERPRINT"#,
    ];
    let rules = rules(&text);
    let expected = expected.map(|line| line.replace("FINGERPRINT", &shown));
    assert_eq!(rules.card(), expected);
    assert_eq!(rules.lines()[4].number, 5);
    assert!(matches!(rules.lines()[1].rule, Rule::HomeFolder(_)));
}

#[test]
fn red_hat_is_refused() {
    let family = Family::of("rocky 9").expect("a family");
    let error = Rules::parse("[[server]]\nname = \"web1\"\n", family).expect_err("refused");
    assert!(error.reason.contains("not built yet"));
}

#[test]
fn account_names() {
    let rules = rules("keep_name = [\"shop\"]");
    for (name, kept) in [
        ("www-data", true),
        ("postgres", true),
        ("ubuntu", true),
        ("shutdown", true),
        ("shop", true),
        ("shop2", false),
        ("anna", false),
    ] {
        assert_eq!(rules.keeps_name(name), kept, "{name}");
    }
}
