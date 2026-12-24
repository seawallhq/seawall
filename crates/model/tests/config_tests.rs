//! The rules of the settings file, and how it is read.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use model::Route;
use model::config::{Config, ConfigError, LocalRoute, Mode, Settings, load, parse};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NOT_BUILT: &str = "the hosted route is not built yet";

/// The three required keys of `[local]`.
fn required() -> Vec<(&'static str, String)> {
    vec![
        ("url", quoted("http://127.0.0.1:8080/v1")),
        ("model", quoted("gpt-oss-120b")),
        ("model_sha256", quoted(DIGEST)),
    ]
}

fn quoted(text: &str) -> String {
    format!("'{text}'")
}

/// A file in mode local whose `[local]` table has `key` set to `value`, a TOML value.
fn with(key: &'static str, value: &str) -> String {
    let mut keys = required();
    keys.retain(|(name, _)| *name != key);
    keys.push((key, value.to_string()));
    file("mode = 'local'", &keys)
}

fn file(top: &str, keys: &[(&str, String)]) -> String {
    let table: String = keys
        .iter()
        .map(|(key, value)| format!("{key} = {value}\n"))
        .collect();
    format!("{top}\n[local]\n{table}")
}

fn good(text: &str) -> Settings {
    parse(text.as_bytes()).unwrap_or_else(|error| panic!("{error}: {text}"))
}

fn local(text: &str) -> LocalRoute {
    good(text).local.expect("a local route")
}

/// The error of a refused file, whose key must be `key`.
fn refused(text: &str, key: &str) -> ConfigError {
    let error = parse(text.as_bytes()).expect_err(text);
    assert_eq!(error.key.as_deref(), Some(key), "{text}");
    assert!(error.to_string().starts_with(&format!("`{key}`: ")));
    error
}

#[test]
fn modes() {
    for text in ["", "mode = 'off'"] {
        let settings = good(text);
        assert_eq!((settings.mode, settings.local), (Mode::Off, None), "{text}");
    }
    let off = good(&file("mode = 'off'", &required()));
    assert_eq!(off.mode, Mode::Off);
    assert!(off.local.is_some());
    let on = good(&file("mode = 'local'", &required()));
    assert_eq!(on.mode, Mode::Local);
    assert_eq!(
        on.local,
        Some(LocalRoute {
            url: "http://127.0.0.1:8080/v1".into(),
            model: "gpt-oss-120b".into(),
            model_sha256: DIGEST.into(),
            model_path: None,
            api_key_file: None,
            timeout_seconds: 600,
            max_output_tokens: 4096,
        })
    );

    refused(
        "mode = 'off'\n[local]\nurl = 'http://127.0.0.1/v1'",
        "local.model",
    );
    refused("mode = 'local'", "local");
    refused("mode = 'local'\nlocal = 1", "local");
    for value in [
        "'on'",
        "'Local'",
        "''",
        "'hosted'",
        "1",
        "true",
        "['local']",
    ] {
        refused(&format!("mode = {value}"), "mode");
    }
}

#[test]
fn the_hosted_route_is_refused() {
    let hosted = file("mode = 'hosted-and-local'", &required());
    assert_eq!(refused(&hosted, "mode").text, NOT_BUILT);
    let table = "\n[hosted]\nkind = 'own'\n";
    for text in [
        table.to_string(),
        format!("mode = 'off'{table}"),
        file("mode = 'local'", &required()) + table,
        "hosted = 1".to_string(),
    ] {
        assert_eq!(refused(&text, "hosted").text, NOT_BUILT);
    }
}

#[test]
fn default_routes() {
    for (mode, route) in [("off", None), ("local", Some(Route::Local))] {
        let mode = format!("mode = '{mode}'");
        assert_eq!(good(&file(&mode, &required())).default_route(), route);
        let named = format!("{mode}\ndefault_route = 'local'");
        assert_eq!(good(&file(&named, &required())).default_route(), route);
        refused(&named, "local");

        let hosted = file(&format!("{mode}\ndefault_route = 'hosted'"), &required());
        assert_eq!(refused(&hosted, "default_route").text, NOT_BUILT);
        for value in ["'other'", "''", "1"] {
            let text = file(&format!("{mode}\ndefault_route = {value}"), &required());
            refused(&text, "default_route");
        }
    }
}

#[test]
fn local_addresses() {
    let longest = format!("http://127.0.0.1/{}/v1", "a".repeat(256 - 20));
    assert_eq!(longest.len(), 256);
    for url in [
        "http://127.0.0.1:8080/v1",
        "http://127.0.0.1/v1",
        "http://127.0.0.1:1/v1",
        "http://127.0.0.1:65535/v1",
        "http://127.255.255.254:8080/v1",
        "http://[::1]:8080/v1",
        "http://[::1]/v1",
        "http://[0:0:0:0:0:0:0:1]:8080/v1",
        "http://127.0.0.1:8080/slow/v1",
        "http://127.0.0.1:8080/a.b_c~d-E9/v1",
        &longest,
    ] {
        assert_eq!(local(&with("url", &quoted(url))).url, url);
    }

    let too_long = longest.replace("/v1", "a/v1");
    assert_eq!(too_long.len(), 257);
    for url in [
        "",
        "127.0.0.1:8080/v1",
        // Host names.
        "http://localhost:8080/v1",
        "http://model.example.org/v1",
        "http://127.0.0.1.example.org/v1",
        "http:///v1",
        // Other schemes.
        "https://127.0.0.1:8080/v1",
        "HTTP://127.0.0.1:8080/v1",
        "http:/127.0.0.1/v1",
        // Addresses that are not loopback.
        "http://0.0.0.0:8080/v1",
        "http://128.0.0.1:8080/v1",
        "http://192.168.0.1:8080/v1",
        "http://192.0.2.1:8080/v1",
        "http://[::]:8080/v1",
        "http://[::2]:8080/v1",
        "http://[2001:db8::1]:8080/v1",
        "http://[::ffff:127.0.0.1]:8080/v1",
        // Other forms of an address.
        "http://[::1%1]:8080/v1",
        "http://[::1%251]:8080/v1",
        "http://::1/v1",
        "http://[::1/v1",
        "http://[127.0.0.1]/v1",
        "http://127.1/v1",
        "http://2130706433/v1",
        "http://0177.0.0.1/v1",
        "http://0x7f.0.0.1/v1",
        "http:// 127.0.0.1/v1",
        // Ports.
        "http://127.0.0.1:0/v1",
        "http://127.0.0.1:65536/v1",
        "http://127.0.0.1:+80/v1",
        "http://127.0.0.1:/v1",
        "http://127.0.0.1:80:80/v1",
        "http://[::1]:/v1",
        "http://[::1]8080/v1",
        // Other parts of a URL.
        "http://user@127.0.0.1/v1",
        "http://127.0.0.1@example.org/v1",
        "http://127.0.0.1:80@example.org/v1",
        "http://127.0.0.1/v1?a=/v1",
        "http://127.0.0.1?/v1",
        "http://127.0.0.1/v1#/v1",
        "http://127.0.0.1#/v1",
        "http://example.org\\@127.0.0.1/v1",
        // Paths.
        "http://127.0.0.1",
        "http://127.0.0.1/",
        "http://127.0.0.1/v1/",
        "http://127.0.0.1/v2",
        "http://127.0.0.1/xv1",
        "http://127.0.0.1/V1",
        "http://127.0.0.1//v1",
        "http://127.0.0.1/../v1",
        "http://127.0.0.1/./v1",
        "http://127.0.0.1/%2e/v1",
        "http://127.0.0.1/a b/v1",
        "http://127.0.0.1/é/v1",
        &too_long,
    ] {
        refused(&with("url", &quoted(url)), "local.url");
    }
    refused(&with("url", "1"), "local.url");
    let slash = quoted("http://127.0.0.1:8080/slow/v1/");
    assert_eq!(
        refused(&with("url", &slash), "local.url").text,
        "is not http://<loopback address>[:<port>][/<path>]/v1 of at most 256 bytes, with the \
         address written as a number"
    );
}

#[test]
fn numbers_have_bounds_and_defaults() {
    type Read = fn(&LocalRoute) -> u32;
    let keys: [(&str, u32, u32, Read); 2] = [
        ("timeout_seconds", 900, 600, |route| route.timeout_seconds),
        ("max_output_tokens", 16384, 4096, |route| {
            route.max_output_tokens
        }),
    ];
    for (key, most, default, read) in keys {
        let name = format!("local.{key}");
        assert_eq!(read(&local(&file("", &required()))), default);
        for value in [1, most] {
            assert_eq!(read(&local(&with(key, &value.to_string()))), value);
        }
        for value in [
            "0",
            "-1",
            &(most + 1).to_string(),
            "4294967297",
            "1.0",
            "'1'",
            "true",
        ] {
            refused(&with(key, value), &name);
        }
    }
}

#[test]
fn the_values_of_the_local_route() {
    for key in ["url", "model", "model_sha256"] {
        let mut keys = required();
        keys.retain(|(name, _)| *name != key);
        let error = refused(&file("mode = 'local'", &keys), &format!("local.{key}"));
        assert_eq!(error.text, "is missing");
    }

    // The longest name in bytes, and a name that is on no list.
    for name in ["m".repeat(256), "é".repeat(128), "my own/model v2".into()] {
        assert_eq!(local(&with("model", &quoted(&name))).model, name);
    }
    for value in [
        quoted(""),
        quoted(&"m".repeat(257)),
        quoted(&"é".repeat(129)),
        r#""a\nb""#.to_string(),
        r#""a\u007F""#.to_string(),
        "1".to_string(),
    ] {
        refused(&with("model", &value), "local.model");
    }

    for value in [
        quoted(""),
        quoted(&DIGEST.to_uppercase()),
        quoted(&DIGEST[1..]),
        quoted(&format!("{DIGEST}0")),
        quoted(&DIGEST.replace('0', "g")),
        "1".to_string(),
    ] {
        refused(&with("model_sha256", &value), "local.model_sha256");
    }

    let route = local(&with("model_path", "'/srv/models/a.gguf'"));
    assert_eq!(route.model_path, Some(PathBuf::from("/srv/models/a.gguf")));
    let route = local(&with("api_key_file", "'/etc/seawall/key'"));
    assert_eq!(route.api_key_file, Some(PathBuf::from("/etc/seawall/key")));
    for key in ["model_path", "api_key_file"] {
        for value in [
            "''",
            "'models/a.gguf'",
            "'~/a.gguf'",
            r#""/srv/a\u0000b""#,
            r#""/srv/a\nb""#,
            r#""/srv/a\u007F""#,
            "1",
        ] {
            refused(&with(key, value), &format!("local.{key}"));
        }
    }
}

#[test]
fn unknown_keys_are_refused_by_name() {
    refused("other = 1", "other");
    refused("[remote]", "remote");
    refused(&with("temperature", "1"), "local.temperature");
}

#[test]
fn the_first_broken_rule_gives_the_error() {
    let table = "[hosted]\n[local]\nother = 1";
    refused(
        &format!("mode = 1\nx = 1\ndefault_route = 1\n{table}"),
        "mode",
    );
    refused(&format!("x = 1\ndefault_route = 1\n{table}"), "hosted");
    refused("x = 1\ndefault_route = 1\n[local]\nother = 1", "x");
    refused("default_route = 1\n[local]\nother = 1", "default_route");
    refused("mode = 'local'\n[local]\nother = 1", "local.other");
}

/// A new empty folder of one test, removed at its end.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("config-{}-{n}", process::id());
            let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                // A killed run left it, and this process got the id of that one.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("{}: {error}", path.display()),
            }
        }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_missing_file_means_off() {
    let folder = Folder::new();
    let path = folder.join("model.toml");
    let off = Config {
        settings: Settings {
            mode: Mode::Off,
            local: None,
        },
        sha256: None,
    };
    assert_eq!(load(&path), Ok(off));
}

#[test]
fn a_file_that_cannot_be_read_is_an_error() {
    let folder = Folder::new();
    let plain = folder.join("plain");
    fs::write(&plain, "").expect("a file");
    for path in [folder.0.clone(), plain.join("model.toml")] {
        let error = load(&path).expect_err("no settings");
        assert_eq!(error.key, None, "{error}");
    }
}

/// The open of a FIFO would wait for a writer, so the load runs in a thread of its own.
#[test]
fn a_fifo_is_refused_at_once() {
    let folder = Folder::new();
    let path = folder.join("model.toml");
    let made = Command::new("mkfifo").arg(&path).status();
    assert!(made.expect("mkfifo runs").success());
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(load(&path));
    });
    let error = receiver
        .recv_timeout(Duration::from_secs(20))
        .expect("no wait")
        .expect_err("no settings");
    assert_eq!(error.key, None);
    assert!(error.text.ends_with("it is not a regular file"), "{error}");
}

#[test]
fn a_file_has_a_size_limit() {
    let folder = Folder::new();
    let path = folder.join("model.toml");
    let mut text = "#".repeat(64 * 1024);
    fs::write(&path, &text).expect("a file");
    assert_eq!(load(&path).expect("settings").settings.mode, Mode::Off);
    text.push('#');
    fs::write(&path, &text).expect("a file");
    let error = load(&path).expect_err("over the limit");
    assert_eq!(error.key, None);
    assert!(error.text.contains("65536"), "{error}");
}

#[test]
fn a_file_that_is_not_toml_is_an_error_without_its_text() {
    let line = |text: &str| {
        let error = parse(text.as_bytes()).expect_err(text);
        assert_eq!(error.key, None, "{text}");
        for shown in [error.text.clone(), error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains("SECRET"), "{shown}");
            assert!(!shown.contains("99999"), "{shown}");
        }
        error.text
    };
    let at = |number| format!("the settings file is not valid TOML, line {number}");
    assert_eq!(line("mode = SECRETVALUE"), at(1));
    assert_eq!(line("mode = 'local'\n\n[local]\nurl = 'SECRETVALUE"), at(4));
    line("mode = 99999999999999999999");
    line("SECRETVALUE");
    line("mode = 'off'\nmode = 'off'");
    line("[local]\n[local]");

    let error = parse(b"mode = '\xff'").expect_err("not UTF-8");
    assert_eq!(error.key, None);
}

#[test]
fn a_file_cut_inside_the_table_is_refused() {
    let whole = file("mode = 'local'", &required());
    let start = whole.find("[local]").expect("the table");
    let end = whole.find(DIGEST).expect("the digest") + DIGEST.len();
    for cut in start..=end {
        assert!(
            parse(&whole.as_bytes()[..cut]).is_err(),
            "{}",
            &whole[..cut]
        );
    }
}

#[test]
fn the_digest_is_the_one_of_the_file() {
    let folder = Folder::new();
    let path = folder.join("model.toml");
    fs::write(&path, "abc = 1").expect("a file");
    assert!(load(&path).is_err());

    // The digests are from `shasum -a 256`.
    fs::write(&path, "").expect("a file");
    let empty = load(&path).expect("settings");
    assert_eq!(
        empty.sha256.as_deref(),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    fs::write(&path, "mode = \"off\" # a\n").expect("a file");
    let first = load(&path).expect("settings");
    assert_eq!(
        first.sha256.as_deref(),
        Some("7a1b2138f3ccaebb38ea185eab88c387b67f87f9742494a35a809944bb327427")
    );
    assert_eq!(load(&path), Ok(first.clone()));
    fs::write(&path, "mode = \"off\" # b\n").expect("a file");
    let second = load(&path).expect("settings");
    assert_eq!(second.settings, first.settings);
    assert_ne!(second.sha256, first.sha256);
}
