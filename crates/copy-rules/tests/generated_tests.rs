//! The readers of the rules and of the package lists on generated input. CONTRIBUTING.md, "Add a
//! reader", says how to run more inputs.

use crate::common;

use std::fs;

use common::{Server, entry, server_rules, sum};
use copy_rules::class::{Class, Word};
use copy_rules::rules::Rules;
use generated_input::proptest::collection::vec;
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::select;
use generated_input::{check, edited, read};
use protocol::release::Family;

/// The inputs of each property. Not below 256, so that a rare form still comes up.
const CASES: u32 = 256;

const RULES: &str = r#"
[[server]]
name = "web1"
folders = [
  "/srv/app",
  "/opt/tool",
]
files = [
  "/srv/other/run.php",
  "/srv/other/list.csv",
]
also = [{ folder = "/srv/app/lists", kinds = [".csv", ".txt"] }]
own = ["192.0.2.0/24", "2001:db8::1"]
keep_name = ["shop"]
keep = [{ file = "/srv/app/a.ini", key = "mode" }]
secret_at = [{ file = "/srv/app/a.ini", key = "pin" }]
not_secret = [{ file = "/srv/app/a.ini", key = "salt", value = "blue" }]
pair = [[{ file = "/srv/app/a.ini", key = "one" }, { file = "/srv/app/a.ini", key = "two" }]]
"#;

/// Rules that name a place that no rule can open. An edit can turn one into another form.
const HOSTILE: [&str; 6] = [
    "[[server]]\nname = \"web1\"\nfolders = [\n\"/etc\",\n\"/srv/app\",\n]\n",
    "[[server]]\nname = \"web1\"\nfolders = [\n\"/srv/app/.ssh\",\n\"/srv\",\n]\n",
    "[[server]]\nname = \"web1\"\nfolders = [\n\"/home/anna\",\n\"/srv\",\n]\n",
    "[[server]]\nname = \"web1\"\nfiles = [\n\"/etc/shadow\",\n\"/srv/app/server.key\",\n]\n",
    "[[server]]\nname = \"web1\"\nfiles = [\n\"/home/anna/a.php\",\n\"/srv/a.php\",\n]\n",
    "[[server]]\nname = \"web1\"\nfolders = [\n\"/srv\",\n]\nalso = [{ folder = \"/srv\", kinds = [\n\".key\",\n\".csv\",\n] }]\n",
];

/// The number of rules in a text, counted without the reader.
fn count_rules(text: &str) -> usize {
    let table: toml::Table = toml::from_str(text).expect("a table");
    let server = table["server"][0].as_table().expect("a server");
    let lists = server.iter().filter_map(|(key, value)| {
        let list = value.as_array()?;
        Some(match key.as_str() {
            "also" => list
                .iter()
                .map(|also| also["kinds"].as_array().map_or(0, Vec::len))
                .sum(),
            _ => list.len(),
        })
    });
    lists.sum()
}

#[test]
fn edited_rules() {
    let server = Server::new();
    let guarded = [
        "/etc/shadow",
        "/etc/ssl/private/web.pem",
        "/home/anna/a.php",
        "/srv/app/.ssh/config.php",
        "/srv/app/server.key",
        "/srv/app/token.php",
        "/var/lib/mysql/shop.php",
    ];
    for path in guarded {
        server.file(path, "text\n");
    }
    server.file("/srv/app/token.php", common::private_key());
    server.file("/srv/app/a.ini", "mode = 1\n");
    let texts = HOSTILE.iter().chain([&RULES]).map(|t| t.to_string());
    check(CASES, edited(texts.collect()), |text| {
        let rules = read("Rules::parse", &text, || {
            Rules::parse(&text, Family::Debian).map(|rules| rules.lines().to_vec())
        });
        let Ok(lines) = rules else {
            return Ok(());
        };
        let rules = Rules::parse(&text, Family::Debian).expect("the same rules");
        prop_assert_eq!(lines.len(), count_rules(&text));
        prop_assert_eq!(rules.card().len(), lines.len());
        let Ok(rules) = rules.for_server::<&str>(&[]) else {
            return Ok(());
        };
        if let Ok(listing) = rules.read(server.root()) {
            for path in guarded {
                let class = entry(&listing, path).class();
                prop_assert!(!matches!(class, Class::B | Class::D), "{path}: {class:?}");
            }
        }
        Ok(())
    });
}

#[test]
fn edited_lists() {
    let server = Server::new();
    let conffile = format!(" /etc/shop.conf {}", sum(b"a\n"));
    server.package(
        "shop",
        &[
            ("/usr/share/shop/run.php", "code\n"),
            ("/usr/share/shop/other.php", "other\n"),
            ("/etc/shop.conf", "a\n"),
        ],
        &conffile,
    );
    let changed = "/usr/share/shop/run.php";
    server.file(changed, "changed\n");
    let diversions = "/var/lib/dpkg/diversions";
    server.file(diversions, "/usr/bin/a\n/usr/bin/a.real\nshop\n");
    let rules = server_rules("");
    let files = [
        "/var/lib/dpkg/status",
        diversions,
        "/var/lib/dpkg/info/shop.list",
        "/var/lib/dpkg/info/shop.md5sums",
    ];
    for file in files {
        let whole = fs::read_to_string(server.at(file)).expect("a list");
        check(CASES, edited(vec![whole.clone()]), |text| {
            server.file(file, &text);
            let listing = read("ServerRules::read", &text, || rules.read(server.root()));
            if let Ok(listing) = listing {
                prop_assert_ne!(entry(&listing, changed).word(), Some(Word::Same));
            }
            Ok(())
        });
        server.file(file, whole);
    }
}

/// How a file of a built package stands in the lists.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Form {
    Plain,
    Conffile,
    Obsolete,
    /// A person diverted it to the same name with `.real`.
    Diverted,
}

#[test]
fn built_lists() {
    let names = select(vec![
        "a", "b c", "é", "x  y", "-", "#", ":", "a:b", "obsolete",
    ]);
    let forms = select(vec![
        Form::Plain,
        Form::Conffile,
        Form::Obsolete,
        Form::Diverted,
    ]);
    let states = select(vec![
        ("install ok installed", true),
        ("hold ok triggers-awaited", true),
        ("deinstall ok config-files", false),
    ]);
    let package = (states, vec((names, forms), 0..5));
    check(CASES, vec(package, 1..4), |packages| {
        let server = Server::new();
        let mut diversions = String::new();
        let mut expected = Vec::new();
        for (number, ((state, installed), files)) in packages.iter().enumerate() {
            let mut list = "/.\n".to_string();
            let mut conffiles = Vec::new();
            for (at, (name, form)) in files.iter().enumerate() {
                let path = format!("/opt/{number}/{at}/{name}");
                let real = format!("{path}.real");
                list += &format!("{path}\n");
                server.file(&path, "a\n");
                match form {
                    Form::Plain => {}
                    Form::Conffile => conffiles.push(format!(" {path} {}", sum(b"a\n"))),
                    Form::Obsolete => conffiles.push(format!(" {path} newconffile obsolete")),
                    Form::Diverted => {
                        server.file(&real, "a\n");
                        diversions += &format!("{path}\n{real}\n:\n");
                    }
                }
                let of_package = *installed && *form != Form::Obsolete;
                let place = if *form == Form::Diverted { real } else { path };
                expected.push((place, of_package));
            }
            let name = format!("p{number}");
            server.file(&format!("/var/lib/dpkg/info/{name}:amd64.list"), list);
            server.status(&name, state, &conffiles.join("\n"));
        }
        server.file("/var/lib/dpkg/diversions", &diversions);
        let listing = server.listing("");
        for (path, of_package) in expected {
            let class = if of_package { Class::A } else { Class::F };
            prop_assert_eq!(entry(&listing, &path).class(), class, "{}", path);
        }
        Ok(())
    });
}
