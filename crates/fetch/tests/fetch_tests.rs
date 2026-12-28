//! Tests of whole runs, through `run` and through the program.
//!
//! Every folder is a temporary one and every server listens on 127.0.0.1. Every start of the
//! program names its configuration, so no test can reach a real feed.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use advisories::config::{AdvisoriesConfig, Format, Source};
use advisories::form::{Meta, ReleaseFile};
use advisories::index::AdvisoryIndex;
use advisories::releases::by_id;
use fetch::{FetchError, FromFile, Outcome, run};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[path = "../../gateway/tests/support/closed_port.rs"]
mod closed_port;
#[path = "../../cli/tests/support/skip.rs"]
mod skip;
mod support;
use closed_port::ClosedPort;
use support::{
    DEBIAN, Server, cut_chunked, ok, redirect, status, ubuntu, with_length, without_length,
};

/// 2023-11-14T22:13:20Z
const NOW: u64 = 1_700_000_000;
const DEBIANS: [&str; 2] = ["debian-12", "debian-13"];
const UBUNTUS: [&str; 4] = [
    "ubuntu-20.04",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
];
const ALL: [&str; 6] = [
    "debian-12",
    "debian-13",
    "ubuntu-20.04",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
];

// --- Folders ---------------------------------------------------------------------------------

/// A temporary folder that goes with the test.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("seawall-fetch-{}-{n}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Whether modes stop this user. They do not stop root, and then the caller skips its checks.
#[track_caller]
fn modes_hold() -> bool {
    let dir = Temp::new();
    mode(&dir.0, 0o500);
    let held = File::create(dir.join("file")).is_err();
    mode(&dir.0, 0o700);
    if !held {
        skip::skip("modes do not stop root");
    }
    held
}

/// Every path under a folder, with the bytes of each file and the target of each link.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            let bytes = if kind.is_symlink() {
                let target = fs::read_link(&path).unwrap();
                target.to_str().unwrap().as_bytes().to_vec()
            } else if kind.is_dir() {
                folders.push(path.clone());
                Vec::new()
            } else {
                fs::read(&path).unwrap()
            };
            found.insert(path, bytes);
        }
    }
    found
}

/// The names in `generations/`, sorted.
fn generations(dir: &Temp) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The target of the link `current`.
fn current(dir: &Temp) -> String {
    let target = fs::read_link(dir.join("current")).unwrap();
    target.to_str().unwrap().to_string()
}

fn current_file(dir: &Temp, name: &str) -> PathBuf {
    dir.join("current").join(name)
}

fn meta(dir: &Temp) -> Meta {
    Meta::parse(&fs::read(current_file(dir, "meta.json")).unwrap()).unwrap()
}

/// The file of a release and its data time.
fn data(dir: &Temp, id: &str) -> (Vec<u8>, String) {
    let bytes = fs::read(current_file(dir, &format!("{id}.json"))).unwrap();
    (bytes, meta(dir).releases[id].data_time.clone())
}

fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

// --- Runs ------------------------------------------------------------------------------------

/// A configuration with one source for each release, at `base` and the path of its feed.
fn config(dir: &Temp, base: &str, ids: &[&str]) -> AdvisoriesConfig {
    let source = |id: &&str| {
        let (format, path) = if id.starts_with("debian") {
            (Format::DebianTracker, "/debian")
        } else if id.starts_with("rhel") {
            (Format::RpmAdvisories, "/rpm")
        } else {
            (Format::UbuntuOsv, "/ubuntu")
        };
        Source {
            release: by_id(id).unwrap(),
            format,
            url: format!("{base}{path}"),
        }
    };
    AdvisoriesConfig {
        feed_dir: dir.0.clone(),
        sources: ids.iter().map(source).collect(),
        ..AdvisoriesConfig::default()
    }
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A server with both feeds, and a folder for the data.
struct Setup {
    server: Server,
    dir: Temp,
}

impl Setup {
    fn new() -> Self {
        let feeds = [
            ("/debian", ok(DEBIAN.as_bytes())),
            ("/ubuntu", ok(&ubuntu())),
        ];
        Self {
            server: Server::start(feeds),
            dir: Temp::new(),
        }
    }

    fn config(&self, ids: &[&str]) -> AdvisoriesConfig {
        config(&self.dir, &self.server.url(""), ids)
    }

    fn try_run(&self, ids: &[&str], now: u64) -> Result<Outcome, FetchError> {
        run(&self.config(ids), &[], &self.server.roots(), at(now))
    }

    fn run(&self, ids: &[&str], now: u64) -> Outcome {
        self.try_run(ids, now).unwrap()
    }

    /// A run in which nothing fails.
    fn good(&self, ids: &[&str], now: u64) -> String {
        let outcome = self.run(ids, now);
        assert_eq!(outcome.failures, [""; 0]);
        outcome.generation.unwrap()
    }

    /// A run with copied feeds.
    fn copied(&self, ids: &[&str], files: &[(&str, &Path)], now: u64) -> Outcome {
        self.try_copied(ids, files, now).unwrap()
    }

    fn try_copied(
        &self,
        ids: &[&str],
        files: &[(&str, &Path)],
        now: u64,
    ) -> Result<Outcome, FetchError> {
        run(&self.config(ids), &from_files(files), &[], at(now))
    }
}

fn from_files(files: &[(&str, &Path)]) -> Vec<FromFile> {
    let from = |(id, path): &(&str, &Path)| FromFile {
        release: by_id(id).unwrap(),
        path: path.to_path_buf(),
    };
    files.iter().map(from).collect()
}

/// A copied feed with a modification time.
fn copy(path: &Path, bytes: &[u8], modified: u64) {
    fs::write(path, bytes).unwrap();
    let file = File::options().write(true).open(path).unwrap();
    file.set_modified(at(modified)).unwrap();
}

/// Checks that there is one failure for each release, in this order, and that each says why.
#[track_caller]
fn failed(outcome: &Outcome, ids: &[&str], says: &str) {
    assert_eq!(outcome.failures.len(), ids.len(), "{:?}", outcome.failures);
    for (line, id) in outcome.failures.iter().zip(ids) {
        assert!(line.starts_with(&format!("{id}: ")), "{line}");
        assert!(line.contains(says), "{line:?} does not say {says:?}");
    }
}

/// The Debian feed with a state that no converter knows for one release.
fn debian_with_a_bad(release: &str) -> Vec<u8> {
    let mut feed: Value = serde_json::from_str(DEBIAN).unwrap();
    let state = feed
        .as_object_mut()
        .unwrap()
        .values_mut()
        .flat_map(|package| package.as_object_mut().unwrap().values_mut())
        .find_map(|cve| cve["releases"].get_mut(release))
        .unwrap();
    state["status"] = json!("unheard");
    feed.to_string().into_bytes()
}

#[test]
fn both_feeds_give_one_generation() {
    let setup = Setup::new();
    let outcome = setup.run(&ALL, NOW);
    let name = "20231114T221320Z";
    assert_eq!(outcome.failures, [""; 0]);
    assert_eq!(outcome.generation.as_deref(), Some(name));
    assert_eq!(outcome.releases.len(), ALL.len());

    // One request for each feed, with no header that says more than the client's name.
    let requests = setup.server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /debian HTTP/1.1\r\n"));
    assert!(requests[1].starts_with("GET /ubuntu HTTP/1.1\r\n"));
    for line in requests.iter().flat_map(|request| request.lines().skip(1)) {
        let header = line.split(':').next().unwrap();
        assert!(
            ["host", "user-agent", "accept", ""].contains(&header),
            "{line}"
        );
    }

    assert_eq!(current(&setup.dir), format!("generations/{name}"));
    assert_eq!(generations(&setup.dir), [name]);
    let mut names: Vec<_> = tree(&setup.dir.0)
        .into_keys()
        .map(|path| {
            path.strip_prefix(&setup.dir.0)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        })
        .collect();
    names.sort();
    let mut expected: Vec<String> = ALL
        .iter()
        .map(|id| format!("generations/{name}/{id}.json"))
        .chain([format!("generations/{name}/meta.json")])
        .chain(["current", "generations", "lock"].map(str::to_string))
        .chain([format!("generations/{name}")])
        .collect();
    expected.sort();
    assert_eq!(names, expected);

    let meta = meta(&setup.dir);
    assert_eq!(meta.generation, name);
    assert_eq!(meta.releases.len(), ALL.len());
    for (id, entries) in &outcome.releases {
        let of = &meta.releases[id];
        let (path, feed) = if id.starts_with("debian") {
            ("/debian", DEBIAN.as_bytes().to_vec())
        } else {
            ("/ubuntu", ubuntu())
        };
        assert_eq!(of.url, setup.server.url(path));
        assert_eq!(of.fetch_time, "2023-11-14T22:13:20Z");
        assert_eq!(of.data_time, of.fetch_time);
        assert_eq!(of.feed_time, None);
        assert_eq!(of.download_sha256, sha256(&feed));
        assert_eq!(of.entries, *entries);
        let bytes = fs::read(current_file(&setup.dir, &format!("{id}.json"))).unwrap();
        assert_eq!(of.file_sha256, sha256(&bytes));
        let file = ReleaseFile::parse(&bytes).unwrap();
        let index = AdvisoryIndex::build(file, &meta).unwrap();
        assert_eq!(index.release().id, id);
        assert!(index.fresh(NOW, 1).is_ok());
    }
}

#[test]
fn a_second_download_of_the_same_bytes_moves_the_data_time() {
    let setup = Setup::new();
    setup.good(&DEBIANS, NOW);
    let (bytes, _) = data(&setup.dir, "debian-12");
    assert_eq!(setup.good(&DEBIANS, NOW + 60), "20231114T221420Z");
    let expected = (bytes, "2023-11-14T22:14:20Z".to_string());
    assert_eq!(data(&setup.dir, "debian-12"), expected);
}

#[test]
fn a_failed_feed_keeps_the_data_of_its_releases() {
    let setup = Setup::new();
    setup.good(&ALL, NOW);
    let old: Vec<_> = DEBIANS.iter().map(|id| data(&setup.dir, id)).collect();
    let feed = DEBIAN.as_bytes();
    let cut = &feed[..5000];
    let cases = [
        (status("404 Not Found"), "404"),
        (status("204 No Content"), "status 204"),
        (with_length(feed.len() as u64, cut), "the download failed"),
        (cut_chunked(cut), "the download failed"),
        (without_length(cut), "the Debian feed"),
        (ok(b"<html>maintenance</html>"), "the Debian feed"),
    ];
    let mut now = NOW;
    for (reply, says) in cases {
        now += 60;
        setup.server.set("/debian", reply);
        let outcome = setup.run(&ALL, now);
        failed(&outcome, &DEBIANS, says);
        assert!(outcome.generation.is_some());
        for (id, old) in DEBIANS.iter().zip(&old) {
            assert_eq!(&data(&setup.dir, id), old);
        }
        let new = &meta(&setup.dir).releases["ubuntu-24.04"].data_time;
        assert_eq!(new, &format!("2023-11-14T22:{}:20Z", 13 + (now - NOW) / 60));
    }

    setup.server.set("/debian", ok(feed));
    setup.good(&ALL, now + 60);
    assert_ne!(data(&setup.dir, "debian-12").1, old[0].1);
}

#[test]
fn when_every_feed_fails_nothing_moves() {
    let setup = Setup::new();
    setup.server.set("/debian", status("500 Oops"));
    let outcome = setup.run(&DEBIANS, NOW);
    failed(&outcome, &DEBIANS, "500");
    assert_eq!(outcome.generation, None);
    assert!(!setup.dir.join("current").exists());

    setup.server.set("/debian", ok(DEBIAN.as_bytes()));
    setup.good(&ALL, NOW);
    let before = tree(&setup.dir.0);
    setup.server.set("/debian", status("500 Oops"));
    setup.server.set("/ubuntu", status("500 Oops"));
    let outcome = setup.run(&ALL, NOW + 60);
    failed(&outcome, &ALL, "500");
    assert_eq!(outcome.generation, None);
    assert_eq!(tree(&setup.dir.0), before);
}

#[test]
fn one_refused_release_does_not_stop_the_others() {
    let setup = Setup::new();
    setup.good(&DEBIANS, NOW);
    let old = data(&setup.dir, "debian-13");

    setup
        .server
        .set("/debian", ok(&debian_with_a_bad("trixie")));
    // Debian 11 has no data in the feed and none from before, so the generation lacks it.
    let outcome = setup.run(&["debian-11", "debian-12", "debian-13"], NOW + 60);
    assert_eq!(outcome.failures.len(), 2, "{:?}", outcome.failures);
    assert!(outcome.failures[0].starts_with("debian-11: "));
    assert!(outcome.failures[1].starts_with("debian-13: "));
    assert!(outcome.failures[1].contains("unheard"));
    assert_eq!(data(&setup.dir, "debian-13"), old);
    assert_eq!(data(&setup.dir, "debian-12").1, "2023-11-14T22:14:20Z");
    let meta = meta(&setup.dir);
    let ids: Vec<&String> = meta.releases.keys().collect();
    assert_eq!(ids, DEBIANS.iter().collect::<Vec<_>>());
}

#[test]
fn only_https_and_trusted_servers() {
    let setup = Setup::new();
    let ids = ["debian-12"];

    setup.server.set("/moved", ok(DEBIAN.as_bytes()));
    setup.server.set("/debian", redirect("/moved"));
    setup.good(&ids, NOW);

    // The listener answers nothing, and the client must not even connect.
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    plain.set_nonblocking(true).unwrap();
    let to = format!("http://{}/debian", plain.local_addr().unwrap());
    setup.server.set("/debian", redirect(&to));
    failed(&setup.run(&ids, NOW), &ids, "https");
    assert_eq!(plain.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

    let feed = || [("/debian", ok(DEBIAN.as_bytes()))];
    let other = Server::start(feed());
    let outcome = run(&setup.config(&ids), &[], &other.roots(), at(NOW)).unwrap();
    failed(&outcome, &ids, "invalid peer certificate");

    let named = Server::with_name("feeds.example", feed());
    let config = config(&setup.dir, &named.url(""), &ids);
    let outcome = run(&config, &[], &named.roots(), at(NOW)).unwrap();
    failed(&outcome, &ids, "not valid for name");
    assert_eq!(named.requests(), [""; 0]);
}

#[test]
fn a_content_length_over_the_limit_is_refused_before_the_body() {
    let setup = Setup::new();
    let limit = 512 * 1024 * 1024;
    setup.server.set("/debian", with_length(limit + 1, b"{"));
    let outcome = setup.run(&["debian-12"], NOW);
    failed(&outcome, &["debian-12"], "it has more than 536870912 bytes");
    // The limit itself passes, and the body is then too short.
    setup.server.set("/debian", with_length(limit, b"{"));
    let outcome = setup.run(&["debian-12"], NOW);
    failed(&outcome, &["debian-12"], "disconnected");
}

#[test]
fn from_file_converts_offline() {
    let setup = Setup::new();
    setup.good(&ALL, NOW);
    let old = data(&setup.dir, "debian-12");
    let requests = setup.server.requests().len();

    let (debian, ubuntus) = (setup.dir.join("d"), setup.dir.join("u"));
    copy(&debian, DEBIAN.as_bytes(), NOW - 86_400);
    copy(&ubuntus, &ubuntu(), NOW + 3600);
    let files = [
        ("debian-13", debian.as_path()),
        ("ubuntu-22.04", &ubuntus),
        ("ubuntu-24.04", &ubuntus),
    ];
    let outcome = setup.copied(&ALL, &files, NOW);
    assert_eq!(outcome.failures, [""; 0]);
    // The name of this second is taken.
    assert_eq!(outcome.generation.as_deref(), Some("20231114T221321Z"));
    assert_eq!(setup.server.requests().len(), requests);

    let meta = meta(&setup.dir);
    assert_eq!(meta.releases.len(), ALL.len());
    assert_eq!(data(&setup.dir, "debian-12"), old);
    let copied = &meta.releases["debian-13"];
    assert_eq!(copied.fetch_time, "2023-11-13T22:13:20Z");
    assert_eq!(copied.data_time, copied.fetch_time);
    assert_eq!(copied.url, setup.server.url("/debian"));
    assert_eq!(copied.download_sha256, sha256(DEBIAN.as_bytes()));
    for id in ["ubuntu-22.04", "ubuntu-24.04"] {
        assert_eq!(meta.releases[id].fetch_time, "2023-11-14T23:13:20Z");
    }
}

#[test]
fn from_file_refusals() {
    let setup = Setup::new();
    let ids = ["debian-12"];
    setup.good(&ids, NOW);
    let good = tree(&setup.dir.join("generations"));

    let copies = Temp::new();
    let late = copies.join("late");
    copy(&late, DEBIAN.as_bytes(), NOW + 3601);
    let cut = copies.join("cut");
    copy(&cut, &DEBIAN.as_bytes()[..5000], NOW);
    let pipe = copies.join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    for (path, says) in [
        (copies.join("missing"), "No such file"),
        (copies.0.clone(), "not a regular file"),
        (pipe, "not a regular file"),
        (late, "in the future"),
        (cut, "the Debian feed"),
    ] {
        let outcome = setup.copied(&ids, &[("debian-12", &path)], NOW);
        failed(&outcome, &ids, says);
        assert_eq!(outcome.generation, None);
        assert_eq!(tree(&setup.dir.join("generations")), good);
    }

    let error = setup.try_copied(&ids, &[("debian-13", &copies.0)], NOW);
    assert_eq!(
        error.unwrap_err().to_string(),
        "debian-13 has no entry in sources"
    );
}

#[test]
fn the_same_file_twice_changes_nothing() {
    let setup = Setup::new();
    let feed = setup.dir.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW);
    let files = [("debian-13", feed.as_path())];
    let ids = ["debian-13"];
    assert!(setup.copied(&ids, &files, NOW).generation.is_some());
    let before = tree(&setup.dir.0);
    let again = setup.copied(&ids, &files, NOW + 60);
    assert_eq!(again.generation, None);
    assert_eq!(again.failures, [""; 0]);
    assert_eq!(tree(&setup.dir.0), before);

    // The time of the file is part of the data.
    copy(&feed, DEBIAN.as_bytes(), NOW + 1);
    assert!(setup.copied(&ids, &files, NOW + 60).generation.is_some());
}

#[test]
fn a_damaged_current_file_is_repaired() {
    let setup = Setup::new();
    let feed = setup.dir.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW);
    let files = [("debian-13", feed.as_path())];
    let ids = ["debian-13"];
    setup.copied(&ids, &files, NOW);
    let good = data(&setup.dir, "debian-13");
    let damaged = current_file(&setup.dir, "debian-13.json");
    for damage in [&|| fs::write(&damaged, "{}").unwrap(), &|| {
        fs::remove_file(&damaged).unwrap()
    }] as [&dyn Fn(); 2]
    {
        damage();
        let outcome = setup.copied(&ids, &files, NOW);
        assert_eq!(outcome.failures, [""; 0]);
        assert!(outcome.generation.is_some());
        assert_eq!(data(&setup.dir, "debian-13"), good);
    }
}

#[test]
fn a_second_run_stops_while_one_holds_the_lock() {
    let setup = Setup::new();
    setup.good(&["debian-12"], NOW);
    // What the run that holds the lock writes looks like a leftover.
    fs::create_dir(setup.dir.join("generations/.new")).unwrap();
    let before = tree(&setup.dir.0);
    let requests = setup.server.requests().len();
    let lock = File::open(setup.dir.join("lock")).unwrap();
    lock.lock().unwrap();
    let error = setup.try_run(&["debian-12"], NOW + 60).unwrap_err();
    assert_eq!(error.to_string(), "another run holds the lock of feed_dir");
    assert_eq!(tree(&setup.dir.0), before);
    assert_eq!(setup.server.requests().len(), requests);
    lock.unlock().unwrap();
    setup.good(&["debian-12"], NOW + 60);
}

#[test]
fn leftovers_of_a_killed_run_are_removed() {
    let setup = Setup::new();
    let new = setup.dir.join("generations/.new");
    fs::create_dir_all(&new).unwrap();
    fs::write(new.join("debian-12.json"), "{").unwrap();
    symlink("generations/.new", setup.dir.join("current.new")).unwrap();
    fs::write(setup.dir.join("download.new"), "half").unwrap();
    fs::write(setup.dir.join("lock"), "").unwrap();

    // They go before the downloads, so also in a run that writes nothing.
    setup.server.set("/debian", status("404 Not Found"));
    failed(&setup.run(&["debian-12"], NOW), &["debian-12"], "404");
    let mut left: Vec<_> = tree(&setup.dir.0).into_keys().collect();
    left.sort();
    assert_eq!(
        left,
        ["generations", "lock"].map(|name| setup.dir.join(name))
    );

    setup.server.set("/debian", ok(DEBIAN.as_bytes()));
    let name = setup.good(&["debian-12"], NOW);
    assert_eq!(generations(&setup.dir), [name.as_str()]);
    assert_eq!(current(&setup.dir), format!("generations/{name}"));
    let mut names: Vec<_> = fs::read_dir(&setup.dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["current", "generations", "lock"]);
}

/// Changes `meta.json` of the current generation.
fn change_meta(dir: &Temp, change: impl Fn(&mut Value)) {
    let path = current_file(dir, "meta.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    change(&mut meta);
    fs::write(path, meta.to_string()).unwrap();
}

fn link_to(dir: &Temp, target: &str) {
    fs::remove_file(dir.join("current")).unwrap();
    symlink(target, dir.join("current")).unwrap();
}

#[test]
fn a_current_that_cannot_be_used() {
    // The damage, and what the line of the release says. No line when there was no data.
    type Damage = (fn(&Temp), Option<&'static str>);
    let cases: [Damage; 9] = [
        (|dir| fs::remove_file(dir.join("current")).unwrap(), None),
        (
            |dir| link_to(dir, "generations/20200101T000000Z"),
            Some("meta.json is missing"),
        ),
        (
            |dir| {
                let target = dir.join(current(dir));
                link_to(dir, target.to_str().unwrap());
            },
            Some("does not name a generation"),
        ),
        (
            |dir| change_meta(dir, |meta| meta["form_version"] = json!(2)),
            Some("form"),
        ),
        (
            |dir| fs::write(current_file(dir, "meta.json"), "no JSON").unwrap(),
            Some("meta.json"),
        ),
        (
            |dir| fs::write(current_file(dir, "debian-12.json"), "no JSON").unwrap(),
            Some("another checksum"),
        ),
        (
            |dir| fs::remove_file(current_file(dir, "debian-12.json")).unwrap(),
            Some("debian-12.json is missing"),
        ),
        (
            |dir| {
                change_meta(dir, |meta| {
                    let entries = &mut meta["releases"]["debian-12"]["entries"];
                    *entries = json!(entries.as_u64().unwrap() + 1);
                });
            },
            Some("another number of entries"),
        ),
        (
            |dir| {
                fs::write(current_file(dir, "debian-12.json"), "no JSON").unwrap();
                change_meta(dir, |meta| {
                    meta["releases"]["debian-12"]["file_sha256"] = json!(sha256(b"no JSON"));
                });
            },
            Some("release file"),
        ),
    ];
    let ids = ["debian-12", "ubuntu-24.04"];
    for (damage, says) in cases {
        let setup = Setup::new();
        setup.good(&ids, NOW);
        damage(&setup.dir);
        setup.server.set("/debian", status("404 Not Found"));
        let outcome = setup.run(&ids, NOW + 60);
        assert!(
            outcome.failures[0].contains("404"),
            "{:?}",
            outcome.failures
        );
        match says {
            None => assert_eq!(outcome.failures.len(), 1),
            Some(says) => {
                assert_eq!(outcome.failures.len(), 2);
                let line = &outcome.failures[1];
                let start = "debian-12: the current data cannot be kept: ";
                assert!(line.starts_with(start), "{line}");
                assert!(line.contains(says), "{line:?} does not say {says:?}");
            }
        }
        // The bad release is gone, and the other one is new.
        let meta = meta(&setup.dir);
        assert_eq!(meta.releases.keys().collect::<Vec<_>>(), ["ubuntu-24.04"]);

        let setup = Setup::new();
        setup.good(&ids, NOW);
        damage(&setup.dir);
        setup.good(&ids, NOW + 60);
        assert_eq!(data(&setup.dir, "debian-12").1, "2023-11-14T22:14:20Z");
    }
}

/// Checks that the error of a stopped run carries the failed download from before the stop.
#[track_caller]
fn stopped_after_404(error: &FetchError, id: &str) {
    assert_eq!(error.failures.len(), 1, "{:?}", error.failures);
    let line = &error.failures[0];
    assert!(line.starts_with(&format!("{id}: ")), "{line}");
    assert!(line.contains("404"), "{line}");
}

#[test]
fn a_folder_in_place_of_the_link_stops_the_run() {
    let setup = Setup::new();
    let ids = ["debian-12", "ubuntu-24.04"];
    fs::create_dir(setup.dir.join("current")).unwrap();
    // The switch fails, and no run leaves its generation behind.
    for now in [NOW, NOW + 60] {
        let error = setup.try_run(&ids, now).unwrap_err();
        assert!(error.to_string().starts_with("current: "), "{error}");
        assert_eq!(error.failures, [""; 0]);
        assert_eq!(generations(&setup.dir), [""; 0]);
        assert!(fs::symlink_metadata(setup.dir.join("current.new")).is_err());
    }

    // With a failed feed, the run needs the old data and stops before it writes.
    setup.server.set("/debian", status("404 Not Found"));
    let error = setup.try_run(&ids, NOW + 120).unwrap_err();
    assert!(error.to_string().starts_with("current: "), "{error}");
    stopped_after_404(&error, "debian-12");
    assert_eq!(generations(&setup.dir), [""; 0]);
    assert!(setup.dir.join("current").is_dir());

    fs::remove_dir(setup.dir.join("current")).unwrap();
    setup.server.set("/debian", ok(DEBIAN.as_bytes()));
    setup.good(&ids, NOW + 180);
}

#[test]
fn an_unreadable_current_file() {
    if !modes_hold() {
        return;
    }
    let setup = Setup::new();
    let ids = ["debian-12", "ubuntu-24.04"];
    setup.good(&ids, NOW);
    let unreadable = current_file(&setup.dir, "debian-12.json")
        .canonicalize()
        .unwrap();
    let old = data(&setup.dir, "debian-12");
    let before = tree(&setup.dir.0);

    mode(&unreadable, 0o000);
    setup.server.set("/debian", status("404 Not Found"));
    let error = setup.try_run(&ids, NOW + 60).unwrap_err();
    assert!(error.to_string().starts_with("debian-12.json: "), "{error}");
    stopped_after_404(&error, "debian-12");
    mode(&unreadable, 0o600);
    assert_eq!(tree(&setup.dir.0), before);

    failed(&setup.run(&ids, NOW + 60), &["debian-12"], "404");
    assert_eq!(data(&setup.dir, "debian-12"), old);

    // A run that needs nothing of the old data does not read it.
    let unreadable = current_file(&setup.dir, "debian-12.json")
        .canonicalize()
        .unwrap();
    mode(&unreadable, 0o000);
    setup.server.set("/debian", ok(DEBIAN.as_bytes()));
    setup.good(&ids, NOW + 120);
    assert_eq!(data(&setup.dir, "debian-12").1, "2023-11-14T22:15:20Z");
}

#[test]
fn only_old_generations_are_removed() {
    let setup = Setup::new();
    let ids = ["debian-12"];
    let foreign = setup.dir.join("generations/keep-me");
    fs::create_dir_all(&foreign).unwrap();
    // What a run that was killed while it removed this generation left.
    let half = setup.dir.join("generations/20200101T000000Z");
    fs::create_dir(&half).unwrap();
    fs::write(half.join("debian-12.json"), "{").unwrap();

    let names: Vec<String> = (0..4).map(|n| setup.good(&ids, NOW + n)).collect();
    let mut left = names[1..].to_vec();
    left.push("keep-me".to_string());
    assert_eq!(generations(&setup.dir), left);

    // Two runs in one second get two names.
    let name = setup.good(&ids, NOW + 3);
    assert_eq!(name, "20231114T221324Z");
    assert_eq!(meta(&setup.dir).generation, name);
    assert_eq!(current(&setup.dir), format!("generations/{name}"));

    // The clock ran ahead before, and it is right again. The current generation and the one
    // before it stay, although three others have newer names.
    let first = setup.good(&ids, NOW - 200);
    let second = setup.good(&ids, NOW - 100);
    assert_eq!(current(&setup.dir), format!("generations/{second}"));
    let newest = [&names[2], &names[3], &name].map(String::as_str);
    let mut left = vec![first.as_str(), &second];
    left.extend(newest);
    left.push("keep-me");
    assert_eq!(generations(&setup.dir), left);
    let third = setup.good(&ids, NOW - 50);
    left[0] = &second;
    left[1] = &third;
    assert_eq!(generations(&setup.dir), left);
}

#[test]
fn an_old_generation_that_stays_is_a_failure() {
    if !modes_hold() {
        return;
    }
    let setup = Setup::new();
    let stuck = setup.dir.join("generations/20200101T000000Z");
    fs::create_dir_all(&stuck).unwrap();
    fs::write(stuck.join("file"), "").unwrap();
    mode(&stuck, 0o500);
    for n in 0..2 {
        setup.good(&["debian-12"], NOW + n);
    }
    let outcome = setup.run(&["debian-12"], NOW + 2);
    mode(&stuck, 0o700);
    assert_eq!(outcome.failures.len(), 1);
    let start = "an old generation stays: 20200101T000000Z: ";
    assert!(outcome.failures[0].starts_with(start));
    let name = outcome.generation.unwrap();
    assert_eq!(current(&setup.dir), format!("generations/{name}"));
}

#[test]
fn a_folder_that_cannot_be_written_stops_the_run() {
    let setup = Setup::new();
    let ids = ["debian-12"];
    let mut config = setup.config(&ids);
    config.feed_dir = setup.dir.join("missing");
    let error = run(&config, &[], &setup.server.roots(), at(NOW)).unwrap_err();
    assert!(error.to_string().starts_with("the lock of feed_dir: "));
    assert_eq!(setup.server.requests(), [""; 0]);
    if !modes_hold() {
        return;
    }

    mode(&setup.dir.0, 0o500);
    let error = setup.try_run(&ids, NOW).unwrap_err().to_string();
    mode(&setup.dir.0, 0o700);
    assert!(error.starts_with("the lock of feed_dir: "), "{error}");

    setup.good(&ids, NOW);
    let link = current(&setup.dir);
    let copies = Temp::new();
    let feed = copies.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW - 60);
    let generations = setup.dir.join("generations");
    let good = tree(&generations);
    type Run<'a> = &'a dyn Fn() -> Result<Outcome, FetchError>;
    let download: Run = &|| setup.try_run(&ids, NOW + 60);
    let from_file: Run = &|| setup.try_copied(&ids, &[("debian-12", &feed)], NOW + 60);
    for (folder, run, says) in [
        (&generations, download, "generations/.new: "),
        (&setup.dir.0, download, "download.new: "),
        (&setup.dir.0, from_file, "current.new: "),
    ] {
        mode(folder, 0o500);
        let error = run().unwrap_err().to_string();
        mode(folder, 0o700);
        assert!(error.starts_with(says), "{error}");
        assert_eq!(current(&setup.dir), link);
        assert_eq!(tree(&generations), good);
    }

    // A leftover that cannot be removed stops the run before a download.
    let new = generations.join(".new");
    fs::create_dir(&new).unwrap();
    fs::write(new.join("debian-12.json"), "{").unwrap();
    let requests = setup.server.requests().len();
    let kept = tree(&setup.dir.join(&link));
    mode(&generations, 0o500);
    let error = download().unwrap_err().to_string();
    mode(&generations, 0o700);
    assert!(error.starts_with("generations/.new: "), "{error}");
    assert_eq!(setup.server.requests().len(), requests);
    assert_eq!(current(&setup.dir), link);
    assert_eq!(tree(&setup.dir.join(&link)), kept);
    setup.good(&ids, NOW + 60);
}

#[test]
fn a_release_that_left_the_configuration_is_not_carried() {
    let setup = Setup::new();
    setup.good(&ALL, NOW);
    setup.good(&UBUNTUS, NOW + 60);
    let meta = meta(&setup.dir);
    assert_eq!(meta.releases.keys().collect::<Vec<_>>(), UBUNTUS);
    assert!(!current_file(&setup.dir, "debian-12.json").exists());
}

#[test]
fn a_release_that_is_new_in_the_configuration_waits_for_its_first_data() {
    let setup = Setup::new();
    // The generation of a configuration without Ubuntu 26.04.
    let before = ["debian-12", "ubuntu-24.04"];
    setup.good(&before, NOW);
    let ids = ["debian-12", "ubuntu-24.04", "ubuntu-26.04"];

    let feed = setup.dir.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW + 60);
    let outcome = setup.copied(&ids, &[("debian-12", &feed)], NOW + 60);
    assert_eq!(outcome.failures, [""; 0]);
    assert!(outcome.generation.is_some());
    assert_eq!(meta(&setup.dir).releases.keys().collect::<Vec<_>>(), before);
    assert!(!current_file(&setup.dir, "ubuntu-26.04.json").exists());

    setup.good(&ids, NOW + 120);
    assert_eq!(meta(&setup.dir).releases.keys().collect::<Vec<_>>(), ids);
    let (bytes, time) = data(&setup.dir, "ubuntu-26.04");
    assert_eq!(time, "2023-11-14T22:15:20Z");
    assert!(!ReleaseFile::parse(&bytes).unwrap().entries.is_empty());
}

#[test]
fn data_by_rpm_package_has_no_converter_and_is_carried() {
    let setup = Setup::new();
    setup.good(&["debian-12"], NOW);
    let file = json!({
        "form_version": 2,
        "release": "rhel-9",
        "complete": false,
        "credits": ["Made-up data"],
        "entries": [{"package": "vim-X11", "version": "2:8.2-1", "ids": ["CVE-2026-0001"]}],
    });
    let bytes = file.to_string().into_bytes();
    fs::write(current_file(&setup.dir, "rhel-9.json"), &bytes).unwrap();
    change_meta(&setup.dir, |meta| {
        let mut release = meta["releases"]["debian-12"].clone();
        release["file_sha256"] = json!(sha256(&bytes));
        release["entries"] = json!(1);
        meta["releases"]["rhel-9"] = release;
    });
    let old = data(&setup.dir, "rhel-9");
    let ids = ["rhel-9", "debian-12"];
    let says = "no converter reads the format rpm-advisories";

    let outcome = setup.run(&ids, NOW + 60);
    failed(&outcome, &["rhel-9"], says);
    let requests = setup.server.requests();
    assert!(requests.iter().all(|r| r.starts_with("GET /debian ")));
    assert_eq!(requests.len(), 2);
    assert_eq!(data(&setup.dir, "rhel-9"), old);
    assert_eq!(data(&setup.dir, "debian-12").1, "2023-11-14T22:14:20Z");

    // The copied file is not opened: this one does not exist.
    let missing = setup.dir.join("missing");
    let outcome = setup.copied(&ids, &[("rhel-9", &missing)], NOW + 120);
    failed(&outcome, &["rhel-9"], says);
    assert_eq!(outcome.generation, None);
}

// --- The program -----------------------------------------------------------------------------

/// The program, without the variables of this machine that change what it trusts and asks.
fn program(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-fetch"));
    for name in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"] {
        command.env_remove(name).env_remove(name.to_lowercase());
    }
    command
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR");
    command.args(args).stdin(Stdio::null());
    command
}

/// Checks the exit code, and that every message is one line of printable ASCII.
#[track_caller]
fn check(output: &Output, code: i32, says: &str) {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    let (out, err) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(code), "{out}{err}");
    let (says_it, silent) = if code == 0 {
        (&out, &err)
    } else {
        (&err, &out)
    };
    assert!(says_it.contains(says), "{says_it:?} does not say {says:?}");
    assert_eq!(silent, "");
    assert_eq!(says_it.lines().count(), 1, "{says_it}");
    assert!(says_it.starts_with("seawall-fetch: ") && says_it.ends_with('\n'));
    let line = says_it.trim_end_matches('\n');
    assert!(
        line.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
        "{line:?}"
    );
}

/// Checks the output of a run whose download failed. The certificate store of this machine can be
/// readable only in part, and then its line comes first.
#[track_caller]
fn check_failed_download(mut output: Output) {
    let store = b"seawall-fetch: the certificate store of the system was read only in part: ";
    let end = output.stderr.iter().position(|b| *b == b'\n');
    if let Some(end) = end.filter(|end| end + 1 < output.stderr.len())
        && output.stderr.starts_with(store)
    {
        output.stderr.drain(..=end);
    }
    check(&output, 1, "debian-12: the download failed");
}

/// Writes a configuration with one source, beside a key of the gateway.
fn write_config(dir: &Temp, url: &str) -> String {
    let path = dir.join("config.toml");
    let text = format!(
        "other = 1\n[advisories]\nfeed_dir = {:?}\n\
         sources = [{{ release = \"debian-12\", format = \"debian-tracker\", url = {url:?} }}]\n",
        dir.0
    );
    fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

#[test]
fn exit_codes() {
    let dir = Temp::new();
    let closed = ClosedPort::new();
    let config = write_config(&dir, &format!("https://127.0.0.1:{}/", closed.port()));
    let feed = dir.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW);
    let from = format!("debian-12={}", feed.display());
    let run = |args: &[&str]| program(args).output().unwrap();

    let good = ["--config", &config, "--from-file", &from];
    check(&run(&good), 0, "entries: debian-12 ");
    check(&run(&good), 0, "the data did not change");
    check_failed_download(run(&["--config", &config]));
    let missing = format!("debian-12={}", dir.join("m\u{e4}\nissing").display());
    let bad = ["--config", &config, "--from-file", &missing];
    check(&run(&bad), 1, "debian-12: No such file");

    // The configuration.
    let other = dir.join("other.toml");
    let path = other.to_str().unwrap();
    check(
        &run(&["--config", path]),
        2,
        "the configuration: No such file",
    );
    let long = format!("# {}", "x".repeat(64 * 1024));
    for (text, says) in [
        (&b"[advisories"[..], "the configuration: "),
        (b"a = \"\xff\"", "not UTF-8"),
        (b"advisories = 1", "advisories is not a table"),
        (b"[advisories]\nmax_age_days = 0", "max_age_days"),
        (b"[advisories]\nextra = 0", "extra"),
        (long.as_bytes(), "more than 65536 bytes"),
    ] {
        fs::write(&other, text).unwrap();
        check(&run(&["--config", path]), 2, says);
    }
    if modes_hold() {
        mode(&other, 0o000);
        check(&run(&["--config", path]), 2, "Permission denied");
    }
    for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        let with = |args: &[&str]| program(args).env(name, "/dev/null").output().unwrap();
        check(&with(&["--config", &config]), 2, name);
        // A run with copied feeds uses no certificate.
        check(&with(&good), 0, "the data did not change");
    }

    // The arguments.
    let usage: [&[&str]; 11] = [
        &["--other"],
        &["file"],
        &["--config"],
        &["--config", &config, "--config", &config],
        &["--config", &config, "--from-file"],
        &["--config", &config, "--from-file", "debian-12"],
        &["--config", &config, "--from-file", "debian-12="],
        &["--config", &config, "--from-file", "debian-10=x"],
        &["--config", &config, "--from-file", "debian-13=x"],
        &[
            "--config",
            &config,
            "--from-file",
            &from,
            "--from-file",
            &from,
        ],
        &["--help"],
    ];
    for args in usage {
        check(&run(args), 64, "usage: seawall-fetch ");
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut command = program(&["--config"]);
        command.arg(std::ffi::OsStr::from_bytes(b"\xff"));
        check(&command.output().unwrap(), 64, "not UTF-8");
    }
}

#[test]
fn a_run_that_stops_prints_its_failures_first() {
    let dir = Temp::new();
    fs::create_dir(dir.join("current")).unwrap();
    let source = |id| {
        format!("{{ release = {id:?}, format = \"debian-tracker\", url = \"https://127.0.0.1/\" }}")
    };
    let text = format!(
        "[advisories]\nfeed_dir = {:?}\nsources = [{}, {}]\n",
        dir.0,
        source("debian-12"),
        source("debian-13")
    );
    let config = dir.join("config.toml");
    fs::write(&config, text).unwrap();
    let feed = dir.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW);
    let missing = format!("debian-12={}", dir.join("missing").display());
    let good = format!("debian-13={}", feed.display());
    let config = config.to_str().unwrap();
    let args = ["--config", config, "--from-file", &missing];
    let output = program(&args)
        .args(["--from-file", &good])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    let err = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err}");
    let failure = "seawall-fetch: debian-12: No such file";
    assert!(lines[0].starts_with(failure), "{err}");
    assert!(lines[1].starts_with("seawall-fetch: current: "), "{err}");
}

/// The connection of the program, which must come within 60 seconds and before the program ends.
fn accept(listener: &TcpListener, program: &mut Child) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error}"),
        }
        if let Some(status) = program.try_wait().unwrap() {
            panic!("the program made no connection and ended with {status}");
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the program made no connection"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_killed_download_leaves_the_old_generation() {
    let dir = Temp::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = write_config(
        &dir,
        &format!("https://{}/", listener.local_addr().unwrap()),
    );
    let feed = dir.join("feed");
    copy(&feed, DEBIAN.as_bytes(), NOW);
    let from = format!("debian-12={}", feed.display());
    let from_file = ["--config", &config, "--from-file", &from];
    check(&program(&from_file).output().unwrap(), 0, "generation");
    let before = tree(&dir.0);

    let mut download = program(&["--config", &config])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // The connection shows that the download has begun. The server never answers.
    let connection = accept(&listener, &mut download);
    download.kill().unwrap();
    download.wait().unwrap();
    drop(connection);
    assert_eq!(tree(&dir.0), before);

    copy(&feed, DEBIAN.as_bytes(), NOW + 60);
    check(&program(&from_file).output().unwrap(), 0, "generation");
}

#[test]
fn the_environment_gives_no_proxy() {
    let dir = Temp::new();
    let closed = ClosedPort::new();
    let config = write_config(&dir, &format!("https://127.0.0.1:{}/", closed.port()));
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let url = format!("http://{}", proxy.local_addr().unwrap());
    let output = program(&["--config", &config])
        .env("HTTPS_PROXY", &url)
        .env("ALL_PROXY", &url)
        .output()
        .unwrap();
    check_failed_download(output);
    assert_eq!(proxy.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}
