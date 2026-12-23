//! Tests of whole runs, through `providers` and through the program.
//!
//! Every run writes to a temporary folder, and no test reaches the internet.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use data_tool::sources::{AZURE_PAGE, NAMED_ROOT, PROVIDERS, RDAP_IPV4, RDAP_IPV6};
use data_tool::{Origin, Written, providers};

#[path = "../../cli/tests/support/skip.rs"]
mod skip;

/// The day of the saved copies.
const DAY: &str = "2026-12-23";
const AZURE_FILE: &str =
    "https://download.microsoft.com/download/7/1/d/71d8-5b63/ServiceTags_Public_20261221.json";

/// The files of a folder, by name. A folder in it has no bytes.
type Files = BTreeMap<String, Option<Vec<u8>>>;

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn files(dir: &Path) -> Files {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).ok())
        })
        .collect()
}

/// A temporary folder that goes with the test.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("seawall-data-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                // A killed run left it, and this process got the id of that one.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("{}: {error}", path.display()),
            }
        }
    }

    /// A folder with the hand-written suffixes and nothing else.
    fn first() -> Self {
        let dir = Self::new();
        dir.put("cname-suffixes.txt", b"github.io github\n");
        dir
    }

    /// A folder with an old list.
    fn old() -> Self {
        let dir = Self::first();
        for name in [
            "ranges.txt",
            "rdap-ipv4.json",
            "rdap-ipv6.json",
            "root-hints.txt",
        ] {
            dir.put(name, format!("old {name}").as_bytes());
        }
        dir.put("date", b"2026-01-01\n");
        dir
    }

    /// The saved copies, to change some of them.
    fn copies() -> Self {
        let dir = Self::new();
        for (name, bytes) in files(&fixtures("copies")) {
            dir.put(&name, &bytes.unwrap());
        }
        dir
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn text(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn offline(copies: &Path, out: &Temp) -> Result<Written, String> {
    providers(&Origin::Copies(copies), &out.0, DAY)
}

/// The folder holds exactly the expected list and the suffixes.
fn assert_new_list(out: &Temp) {
    let mut expected = files(&fixtures("expected"));
    let suffixes = b"github.io github\n".to_vec();
    expected.insert("cname-suffixes.txt".to_owned(), Some(suffixes));
    assert_eq!(files(&out.0), expected);
}

#[test]
fn the_saved_copies_give_the_same_bytes_each_time() {
    let out = Temp::first();
    for _ in 0..2 {
        let written = offline(&fixtures("copies"), &out).unwrap();
        assert_new_list(&out);
        assert_eq!(written.date, DAY);
        let expected = [
            ("aws", 5),
            ("azure", 10),
            ("cloudflare", 6),
            ("digitalocean", 4),
            ("fastly", 6),
            ("github", 19),
            ("google-cloud", 5),
            ("oracle-cloud", 12),
        ];
        assert_eq!(written.providers, expected);
    }
    // Another day of the run changes nothing.
    providers(&Origin::Copies(&fixtures("copies")), &out.0, "2027-03-01").unwrap();
    assert_new_list(&out);
}

/// Runs on copies in which one file has another text, or is missing. The run must stop with one line
/// that names the file and does not quote it, and keep every byte of the old list.
fn refused(copy: &str, text: Option<&str>) -> String {
    let copies = Temp::copies();
    match text {
        Some(text) => copies.put(copy, text.as_bytes()),
        None => fs::remove_file(copies.0.join(copy)).unwrap(),
    }
    let out = Temp::old();
    let before = files(&out.0);
    let why = offline(&copies.0, &out).expect_err(copy);
    assert!(why.starts_with(&format!("{copy}: ")), "{why}");
    assert!(!why.contains('\n'), "{why}");
    assert_eq!(files(&out.0), before, "{why}");
    why
}

#[test]
fn a_source_that_is_missing_empty_cut_or_of_another_form_stops_the_run() {
    // For each copy, a range in it, and where a cut must be noticed.
    let ranges = [
        ("aws.json", "3.5.140.0/22", "10.5.140.0/22"),
        ("azure.json", "4.145.74.52/30", "10.145.74.52/30"),
        ("cloudflare-ipv4.txt", "173.245.48.0/20", "192.168.48.0/20"),
        ("cloudflare-ipv6.txt", "2400:cb00::/32", "fd00:cb00::/32"),
        ("digitalocean.csv", "5.101.96.0/21", "10.101.96.0/21"),
        ("fastly.json", "23.235.32.0/20", "127.235.32.0/20"),
        ("github.json", "192.30.252.0/22", "192.168.252.0/22"),
        ("google-cloud.json", "34.1.208.0/20", "10.1.208.0/20"),
        ("oracle-cloud.json", "40.233.0.0/19", "10.233.0.0/19"),
    ];
    let originals = Temp::copies();
    for (copy, range, reserved) in ranges {
        let text = originals.text(copy);
        assert!(text.contains(range), "{copy}");
        refused(copy, None);
        refused(copy, Some(""));
        refused(copy, Some("<html>high demand</html>\n"));

        let cut = match copy {
            // After the first comma of a line.
            "digitalocean.csv" => text.find(',').unwrap() + 1,
            // Inside a range.
            "cloudflare-ipv4.txt" | "cloudflare-ipv6.txt" => text.rfind('/').unwrap(),
            _ => text.len() / 2,
        };
        refused(copy, Some(&text[..cut]));

        let (address, length) = range.split_once('/').unwrap();
        // One more address than the network address.
        let host = match address.strip_suffix("::") {
            Some(network) => format!("{network}::1/{length}"),
            None => {
                let (network, last) = address.rsplit_once('.').unwrap();
                format!("{network}.{}/{length}", last.parse::<u8>().unwrap() + 1)
            }
        };
        let why = refused(copy, Some(&text.replacen(range, &host, 1)));
        assert!(
            why.ends_with("the range is not in its network form"),
            "{why}"
        );
        assert!(why.contains("line "), "{why}");
        assert_eq!(why.contains("column "), copy.ends_with(".json"), "{why}");

        let why = refused(copy, Some(&text.replacen(range, reserved, 1)));
        assert!(
            why.ends_with("the range overlaps a reserved block"),
            "{why}"
        );
        // A range that holds a reserved block overlaps it too.
        if !reserved.contains(':') {
            let why = refused(copy, Some(&text.replacen(range, "0.0.0.0/0", 1)));
            assert!(
                why.ends_with("the range overlaps a reserved block"),
                "{why}"
            );
        }
    }
}

#[test]
fn each_json_source_needs_its_own_form() {
    let originals = Temp::copies();
    for (copy, from, to, says) in [
        ("aws.json", "\"ipv6_prefixes\"", "\"other\"", "form"),
        ("aws.json", "\"ip_prefix\"", "\"other\"", "form"),
        (
            "aws.json",
            "3.5.140.0/22",
            "2400:cb00::/32",
            "a range of the other family",
        ),
        ("azure.json", "\"Public\"", "\"China\"", "is not Public"),
        ("azure.json", "\"addressPrefixes\"", "\"other\"", "form"),
        ("fastly.json", "\"ipv6_addresses\"", "\"other\"", "form"),
        ("github.json", "\"pages\"", "\"other\"", "missing or empty"),
        (
            "google-cloud.json",
            "\"ipv4Prefix\"",
            "\"other\"",
            "without exactly one range",
        ),
        (
            "google-cloud.json",
            "\"service\": \"Google Cloud\"",
            "\"ipv6Prefix\": \"2400:cb00::/32\"",
            "without exactly one range",
        ),
        ("oracle-cloud.json", "\"cidrs\"", "\"other\"", "form"),
        ("oracle-cloud.json", "\"ipv6_cidrs\"", "\"other\"", "form"),
        (
            "cloudflare-ipv4.txt",
            "173.245.48.0/20",
            "2400:cb00::/32",
            "a range of the other family",
        ),
        (
            "cloudflare-ipv6.txt",
            "2400:cb00::/32",
            "173.245.48.0/20",
            "a range of the other family",
        ),
        ("cloudflare-ipv4.txt", "\n", "\n\n", "not a range"),
        ("cloudflare-ipv4.txt", "\n", "\r\n", "not a range"),
        ("digitalocean.csv", ",None", "", "no comma"),
    ] {
        let text = originals.text(copy).replacen(from, to, 1);
        assert_ne!(text, originals.text(copy), "{copy}");
        let why = refused(copy, Some(&text));
        assert!(why.ends_with(says), "{why}");
    }
    for (copy, text) in [
        ("aws.json", r#"{"prefixes": [], "ipv6_prefixes": []}"#),
        ("azure.json", r#"{"cloud": "Public", "values": []}"#),
        ("fastly.json", r#"{"addresses": [], "ipv6_addresses": []}"#),
        ("google-cloud.json", r#"{"prefixes": []}"#),
        ("oracle-cloud.json", r#"{"regions": []}"#),
    ] {
        let why = refused(copy, Some(text));
        assert!(
            why.ends_with("a list of ranges is missing or empty"),
            "{why}"
        );
    }
}

#[test]
fn named_root_needs_13_servers_with_two_addresses() {
    let text = Temp::copies().text("named.root");
    refused("named.root", None);
    refused("named.root", Some(""));
    refused("named.root", Some(&text[..text.len() / 2]));
    refused("named.root", Some("<html>high demand</html>\n"));
    let a = "A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4";
    assert!(text.contains(a));
    for (to, says) in [
        ("", "without its two addresses"),
        (&*format!("{a}\n{a}"), "a second address of one family"),
        (
            "A.ROOT-SERVERS.NET. 3600000 A 2001:503:ba3e::2:31",
            "an address of the other family",
        ),
        ("A.ROOT-SERVERS.NET. 3600000 A word", "not an address"),
        (
            "A.ROOT-SERVERS.NET. word A 198.41.0.4",
            "not a time to live",
        ),
        (
            "Z.ROOT-SERVERS.NET. 3600000 A 198.41.0.4",
            "an address of no root server",
        ),
        (
            "A.ROOT-SERVERS.NET. 3600000 TXT word",
            "a record that does not belong here",
        ),
        (
            "A.ROOT-SERVERS.NET. 3600000 A",
            "not a record of four fields",
        ),
    ] {
        let why = refused("named.root", Some(&text.replacen(a, to, 1)));
        assert!(why.ends_with(says), "{why}");
    }
    // The parser of the list refuses it, so the message names the file of the list.
    let copies = Temp::copies();
    copies.put(
        "named.root",
        text.replacen("198.41.0.4", "10.41.0.4", 1).as_bytes(),
    );
    let why = offline(&copies.0, &Temp::old()).unwrap_err();
    assert_eq!(why, "root-hints.txt: line 1: the address is reserved");
}

#[test]
fn a_registry_table_keeps_its_bytes_or_stops_the_run() {
    let originals = Temp::copies();
    for (copy, range, host, held) in [
        ("rdap-ipv4.json", "41.0.0.0/8", "41.0.0.1/8", "192.0.0.0/8"),
        (
            "rdap-ipv6.json",
            "2001:4200::/23",
            "2001:4200::1/23",
            "2001:c00::/23",
        ),
    ] {
        let text = originals.text(copy);
        // A range that holds a reserved block passes, as the test of the bytes shows.
        assert!(text.contains(&format!("\"{held}\"")), "{copy}");
        refused(copy, None);
        refused(copy, Some(""));
        refused(copy, Some("{}"));
        let why = refused(copy, Some(&text[..text.len() / 2]));
        assert!(why.contains("column "), "{why}");
        for (from, to, says) in [
            (range, host, "the range is not in its network form"),
            (range, held, "the range is listed twice"),
            ("\"1.0\"", "\"2.0\"", "the version is not 1.0"),
        ] {
            let why = refused(copy, Some(&text.replacen(from, to, 1)));
            assert!(why.ends_with(says), "{why}");
        }
    }
    let ipv4 = originals.text("rdap-ipv4.json");
    let why = refused("rdap-ipv6.json", Some(&ipv4));
    assert!(why.ends_with("a range of the other family"), "{why}");
}

#[test]
fn a_cloudflare_file_can_end_with_a_line_feed() {
    let copies = Temp::copies();
    for copy in ["cloudflare-ipv4.txt", "cloudflare-ipv6.txt"] {
        let text = copies.text(copy);
        assert!(!text.ends_with('\n'));
        copies.put(copy, format!("{text}\n").as_bytes());
    }
    let out = Temp::first();
    offline(&copies.0, &out).unwrap();
    assert_new_list(&out);
}

#[test]
fn the_date_of_the_copies_is_a_real_day_up_to_today() {
    for text in [
        "",
        "2026-12-23",
        "2026-02-30\n",
        "today\n",
        "2026-12-23\n\n",
    ] {
        refused("date", Some(text));
    }
    refused("date", None);
    let why = refused("date", Some("2026-12-24\n"));
    assert_eq!(why, "date: the day is later than today");
    // The day of the run itself passes, as the test of the bytes shows.
}

#[test]
fn the_suffixes_are_checked_before_any_download() {
    let no_download = |url: &str| -> Result<Vec<u8>, String> { panic!("asked for {url}") };
    let origin = Origin::Online(&no_download);
    let out = Temp::old();
    for text in ["", "github.io\n", "github.io github\nfastly.net fastly\n"] {
        out.put("cname-suffixes.txt", text.as_bytes());
        let before = files(&out.0);
        let why = providers(&origin, &out.0, DAY).unwrap_err();
        assert!(why.starts_with("cname-suffixes.txt: line "), "{why}");
        assert_eq!(files(&out.0), before);
    }
    fs::remove_file(out.0.join("cname-suffixes.txt")).unwrap();
    let why = providers(&origin, &out.0, DAY).unwrap_err();
    assert!(why.starts_with("cname-suffixes.txt: "), "{why}");
}

/// Every address that an online run asks for, with the name of its saved copy.
fn addresses() -> Vec<(&'static str, &'static str)> {
    let others = [NAMED_ROOT, RDAP_IPV4, RDAP_IPV6];
    let sources = PROVIDERS.iter().map(|(_, source, _)| *source);
    let mut addresses: Vec<_> = sources
        .chain(others)
        .map(|source| (source.url, source.copy))
        .collect();
    addresses.push((AZURE_FILE, "azure.json"));
    addresses
}

/// What the address gives, from the saved copies.
fn answer(url: &str) -> Vec<u8> {
    if url == AZURE_PAGE {
        return format!("<a href=\"{AZURE_FILE}\">").into_bytes();
    }
    let addresses = addresses();
    let (_, copy) = addresses.iter().find(|(known, _)| *known == url).unwrap();
    fs::read(fixtures("copies").join(copy)).unwrap()
}

#[test]
fn a_download_that_fails_keeps_the_old_list() {
    let out = Temp::old();
    let before = files(&out.0);
    for (failing, copy) in addresses() {
        let download = |url: &str| {
            if url == failing {
                Err("the stand-in failed".to_owned())
            } else {
                Ok(answer(url))
            }
        };
        let why = providers(&Origin::Online(&download), &out.0, DAY).unwrap_err();
        assert_eq!(why, format!("{copy}: the stand-in failed"));
        assert_eq!(files(&out.0), before);
    }
    // With every answer, the day is the one of the run.
    let download = |url: &str| Ok(answer(url));
    let written = providers(&Origin::Online(&download), &out.0, DAY).unwrap();
    assert_eq!(written.date, DAY);
    assert_new_list(&out);
}

#[test]
fn a_second_run_stops_at_the_lock() {
    let out = Temp::old();
    let before = files(&out.0);
    let lock = File::open(&out.0).unwrap();
    lock.try_lock().unwrap();
    let why = offline(&fixtures("copies"), &out).unwrap_err();
    assert!(why.ends_with("another run writes to this folder"), "{why}");
    assert_eq!(files(&out.0), before);
    lock.unlock().unwrap();
    offline(&fixtures("copies"), &out).unwrap();
    assert_new_list(&out);
}

#[test]
fn a_rename_that_fails_keeps_the_old_date_and_the_next_run_repairs_the_list() {
    let out = Temp::old();
    let in_the_way = out.0.join("root-hints.txt");
    fs::remove_file(&in_the_way).unwrap();
    fs::create_dir(&in_the_way).unwrap();
    let why = offline(&fixtures("copies"), &out).unwrap_err();
    assert!(why.starts_with("root-hints.txt: "), "{why}");
    assert!(why.ends_with("run the tool again"), "{why}");
    assert_eq!(out.text("date"), "2026-01-01\n");
    let ranges = fs::read(fixtures("expected/ranges.txt")).unwrap();
    assert_eq!(out.text("ranges.txt").as_bytes(), ranges);

    fs::remove_dir(&in_the_way).unwrap();
    offline(&fixtures("copies"), &out).unwrap();
    assert_new_list(&out);
}

#[test]
fn copies_older_than_the_list_replace_the_date_first() {
    let out = Temp::old();
    out.put("date", b"2026-12-24\n");
    // The first file of the list, so only the date can be new.
    let in_the_way = out.0.join("ranges.txt");
    fs::remove_file(&in_the_way).unwrap();
    fs::create_dir(&in_the_way).unwrap();
    let run = || providers(&Origin::Copies(&fixtures("copies")), &out.0, "2026-12-25");
    let why = run().unwrap_err();
    assert!(why.starts_with("ranges.txt: "), "{why}");
    assert_eq!(out.text("date"), format!("{DAY}\n"));
    assert_eq!(out.text("rdap-ipv4.json"), "old rdap-ipv4.json");

    fs::remove_dir(&in_the_way).unwrap();
    run().unwrap();
    assert_new_list(&out);
}

#[test]
fn a_date_in_the_folder_that_is_no_day_does_not_stop_a_run() {
    let out = Temp::old();
    out.put("date", b"9999\n");
    offline(&fixtures("copies"), &out).unwrap();
    assert_new_list(&out);
}

#[test]
fn left_over_new_files_are_overwritten() {
    let out = Temp::old();
    for name in ["ranges.txt", "root-hints.txt", "date"] {
        out.put(&format!(".{name}.new"), &[b'x'; 100_000]);
    }
    offline(&fixtures("copies"), &out).unwrap();
    assert_new_list(&out);
}

#[test]
fn a_new_file_that_cannot_be_written_keeps_the_old_list() {
    // The last of the new files, so the others are written already.
    let out = Temp::old();
    fs::create_dir(out.0.join(".date.new")).unwrap();
    let mut before = files(&out.0);
    let why = offline(&fixtures("copies"), &out).unwrap_err();
    assert!(why.starts_with(".date.new: "), "{why}");
    let mut after = files(&out.0);
    for list in [&mut before, &mut after] {
        list.retain(|name, _| !name.starts_with('.'));
    }
    assert_eq!(after, before);
}

#[test]
fn a_folder_that_cannot_be_written_keeps_the_old_list() {
    let out = Temp::old();
    let mode = |mode| fs::set_permissions(&out.0, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    if File::create(out.0.join("file")).is_ok() {
        mode(0o700);
        skip::skip("modes do not stop root");
        return;
    }
    let before = files(&out.0);
    let result = offline(&fixtures("copies"), &out);
    mode(0o700);
    let why = result.unwrap_err();
    assert!(why.starts_with(".ranges.txt.new: "), "{why}");
    assert_eq!(files(&out.0), before);
}

/// Runs the program without the variables that change its certificate store.
fn program(args: &[&str], variables: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_seawall-data"))
        .args(args)
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .envs(variables.iter().copied())
        .output()
        .unwrap()
}

/// The program failed with exit code 1 and this one line.
fn assert_failed(output: &Output, says: &str) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let line = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(line.starts_with("seawall-data: "), "{line}");
    assert!(line.contains(says), "{line}");
    assert_eq!(line.matches('\n').count(), 1, "{line}");
}

#[test]
fn the_program_writes_the_list_or_says_why_not() {
    let out = Temp::first();
    let folder = out.0.to_str().unwrap();
    let copies = fixtures("copies");
    let copies = copies.to_str().unwrap();
    let good = program(&["providers", "--offline", copies, "--out", folder], &[]);
    assert_eq!(good.status.code(), Some(0));
    assert_new_list(&out);
    let expected = "date 2026-12-23\naws 5\nazure 10\ncloudflare 6\ndigitalocean 4\nfastly 6\n\
                    github 19\ngoogle-cloud 5\noracle-cloud 12\n";
    assert_eq!(String::from_utf8(good.stdout).unwrap(), expected);
    assert!(good.stderr.is_empty());

    let empty = Temp::new();
    let empty = empty.0.to_str().unwrap();
    let no_copies = program(&["providers", "--offline", empty, "--out", folder], &[]);
    assert_failed(&no_copies, "date: ");
    let no_suffixes = program(&["providers", "--offline", copies, "--out", empty], &[]);
    assert_failed(&no_suffixes, "cname-suffixes.txt: ");
    assert_new_list(&out);

    for args in [
        &[][..],
        &["other"],
        &["providers", "--other"],
        &["providers", "word", "--out", folder],
        &["providers", "--out", folder, "--offline"],
    ] {
        assert_eq!(program(args, &[]).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn an_online_run_refuses_another_certificate_store() {
    let out = Temp::old();
    let before = files(&out.0);
    for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        let args = ["providers", "--out", out.0.to_str().unwrap()];
        let output = program(&args, &[(name, "/nowhere")]);
        assert_failed(&output, &format!("{name} is set"));
        assert_eq!(files(&out.0), before);
    }
}
