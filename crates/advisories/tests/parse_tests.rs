//! Tests of the converters: excerpts of the real feeds, and feeds that are damaged or malformed.
//!
//! tests/fixtures/README.md says where the excerpts come from. The malformed feeds are made here.

use std::io::{self, ErrorKind, Read, Write};

use advisories::convert::Converted;
use advisories::form::{Channel, DataError, Entry, FORM_VERSION, Meta, ReleaseFile, ReleaseMeta};
use advisories::index::AdvisoryIndex;
use advisories::releases::{Release, by_id};
use advisories::{debian, ubuntu};
use lzma_rust2::{XzOptions, XzWriter};
use serde_json::{Value, json};
use tar::{Builder, EntryType, Header};

use Channel::{Free, UbuntuPro};

const DEBIAN: &str = include_str!("fixtures/debian-tracker.json");

macro_rules! records {
    ($($path:literal),* $(,)?) => {
        [$(($path, include_str!(concat!("fixtures/", $path)))),*]
    };
}

const UBUNTU: [(&str, &str); 18] = records![
    "osv/cve/2020/UBUNTU-CVE-2020-8131.json",
    "osv/cve/2021/UBUNTU-CVE-2021-3449.json",
    "osv/cve/2022/UBUNTU-CVE-2022-3078.json",
    "osv/cve/2023/UBUNTU-CVE-2023-0881.json",
    "osv/cve/2023/UBUNTU-CVE-2023-1255.json",
    "osv/cve/2024/UBUNTU-CVE-2024-24199.json",
    "osv/cve/2024/UBUNTU-CVE-2024-26979.json",
    "osv/cve/2025/UBUNTU-CVE-2025-31164.json",
    "osv/cve/2025/UBUNTU-CVE-2025-32907.json",
    "osv/cve/2025/UBUNTU-CVE-2025-37818.json",
    "osv/cve/2026/UBUNTU-CVE-2026-102560.json",
    "osv/cve/2026/UBUNTU-CVE-2026-139015.json",
    "osv/cve/2026/UBUNTU-CVE-2026-41990.json",
    "osv/lsn/LSN-0071-1.json",
    "osv/usn/USN-4891-1.json",
    "osv/usn/USN-7604-2.json",
    "osv/usn/USN-8092-1.json",
    "osv/usn/USN-8659-1.json",
];

const DEBIANS: [&str; 2] = ["debian-12", "debian-13"];
const UBUNTUS: [&str; 4] = [
    "ubuntu-20.04",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
];

type Files = Result<Vec<Converted>, DataError>;

fn releases(ids: &[&str]) -> Vec<&'static Release> {
    ids.iter().map(|id| by_id(id).unwrap()).collect()
}

fn debian(feed: &str, ids: &[&str]) -> Files {
    debian::convert(feed.as_bytes(), &releases(ids))
}

fn ubuntu(feed: &[u8], ids: &[&str]) -> Files {
    ubuntu::convert(feed, &releases(ids))
}

/// The entries of a file as `(source, version, channel, ids)`, with the ids joined by a space.
fn rows(converted: &Converted) -> Vec<(&str, &str, Channel, String)> {
    let file = converted.file.as_ref().unwrap();
    assert_eq!(file.release, converted.release.id);
    let row = |e: &'_ Entry| (e.channel, e.ids.join(" "));
    file.entries
        .iter()
        .map(|e| {
            let (channel, ids) = row(e);
            (e.source.as_str(), e.version.as_str(), channel, ids)
        })
        .collect()
}

#[track_caller]
fn check_rows(converted: &Converted, expected: &[(&str, &str, Channel, &str)]) {
    let expected: Vec<_> = expected
        .iter()
        .map(|(source, version, channel, ids)| (*source, *version, *channel, ids.to_string()))
        .collect();
    assert_eq!(rows(converted), expected);
}

#[track_caller]
fn invalid<T: std::fmt::Debug>(result: &Result<T, DataError>, says: &str) {
    let Err(DataError::Invalid(message)) = result else {
        panic!("{says}: {result:?}");
    };
    assert!(message.contains(says), "{message:?} does not say {says:?}");
}

#[track_caller]
fn missing<T: std::fmt::Debug>(result: &Result<T, DataError>, says: &str) {
    let Err(DataError::Missing(message)) = result else {
        panic!("{says}: {result:?}");
    };
    assert!(message.contains(says), "{message:?} does not say {says:?}");
}

// --- Archives --------------------------------------------------------------------------------

fn header(kind: EntryType, size: usize) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(size as u64);
    header.set_mode(0o644);
    header
}

/// A tar of regular files, with its end marker.
fn tar_of<P: AsRef<str>, B: AsRef<[u8]>>(files: &[(P, B)]) -> Vec<u8> {
    let mut tar = Builder::new(Vec::new());
    for (path, bytes) in files {
        let bytes = bytes.as_ref();
        tar.append_data(
            &mut header(EntryType::Regular, bytes.len()),
            path.as_ref(),
            bytes,
        )
        .unwrap();
    }
    tar.into_inner().unwrap()
}

fn xz(bytes: &[u8]) -> Vec<u8> {
    let mut writer = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).unwrap();
    writer.write_all(bytes).unwrap();
    writer.finish().unwrap()
}

fn excerpt() -> Vec<u8> {
    xz(&tar_of(&UBUNTU))
}

/// The excerpt with more records.
fn excerpt_and(more: &[(&str, Value)]) -> Vec<u8> {
    let mut files: Vec<(&str, String)> = UBUNTU.map(|(path, text)| (path, text.into())).to_vec();
    files.extend(more.iter().map(|(path, value)| (*path, value.to_string())));
    xz(&tar_of(&files))
}

/// One `affected` item with one range.
fn affected(ecosystem: &str, source: &str, events: Value) -> Value {
    json!({
        "package": {"ecosystem": ecosystem, "name": source},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
    })
}

fn fixed(ecosystem: &str, source: &str, version: &str) -> Value {
    affected(
        ecosystem,
        source,
        json!([{"introduced": "0"}, {"fixed": version}]),
    )
}

fn record(id: &str, affected: Value) -> Value {
    json!({"id": id, "affected": affected})
}

const NOBLE: &str = "Ubuntu:24.04:LTS";
const NEW: &str = "osv/usn/USN-1-1.json";

// --- The excerpts ----------------------------------------------------------------------------

#[test]
fn the_debian_excerpt_gives_its_fixes() {
    let files = debian(DEBIAN, &DEBIANS).unwrap();
    let aide = "TEMP-0000000-1E0E6D TEMP-0000000-C6139B";
    check_rows(
        &files[0],
        &[
            ("aide", "0.18.3-1+deb12u5", Free, aide),
            ("linux", "6.1.190-1", Free, "CVE-2026-99999"),
            ("linux", "6.1.187-1", Free, "CVE-2026-99998"),
            ("sudo", "1.9.13p3-1+deb12u4", Free, "CVE-2026-35535"),
            ("sudo", "1.9.13p3-1+deb12u2", Free, "CVE-2025-32462"),
        ],
    );
    check_rows(
        &files[1],
        &[
            ("aide", "0.19.1-2+deb13u5", Free, aide),
            // The feed has `1:0.23.0+dfsg-`.
            (
                "golang-golang-x-net",
                "1:0.23.0+dfsg",
                Free,
                "CVE-2023-45288",
            ),
            ("linux", "6.12.113-1", Free, "CVE-2026-99999"),
            ("linux", "6.12.107-1", Free, "CVE-2026-99998"),
            ("sudo", "1.9.16p2-3+deb13u8", Free, "CVE-2026-149763"),
            ("sudo", "1.9.16p2-3+deb13u2", Free, "CVE-2026-35535"),
            ("sudo", "1.9.16p2-3", Free, "CVE-2025-32462 CVE-2025-32463"),
        ],
    );
    // The same feed gives the same files, and the files have the order of the question.
    let reversed = debian(DEBIAN, &["debian-13", "debian-12"]).unwrap();
    assert!(files.iter().eq(reversed.iter().rev()));
}

#[test]
fn the_ubuntu_excerpt_gives_its_fixes() {
    let files = ubuntu(&excerpt(), &UBUNTUS).unwrap();
    // A fix that only a withdrawn record states (node-yarnpkg), a left-out ecosystem
    // (1.1.1f-1ubuntu2.fips.2.8) and an entry without a fix (linux-bluefield) are not there.
    check_rows(
        &files[0],
        &[
            (
                "openssl",
                "1.1.1f-1ubuntu2.fips.7",
                UbuntuPro,
                "CVE-2021-3449",
            ),
            (
                "openssl",
                "1.1.1f-1ubuntu2.3",
                Free,
                "CVE-2021-3449 USN-4891-1",
            ),
            (
                "sudo",
                "1.8.31-1ubuntu1.5+esm1",
                UbuntuPro,
                "CVE-2025-32462 USN-7604-2",
            ),
        ],
    );
    check_rows(
        &files[1],
        &[
            (
                "linux-realtime",
                "5.15.0-1014.14",
                UbuntuPro,
                "CVE-2022-3078",
            ),
            (
                "openssl",
                "3.0.2-0ubuntu1.10+Fips1",
                UbuntuPro,
                "CVE-2023-1255",
            ),
            ("openssl", "3.0.2-0ubuntu1.10", Free, "CVE-2023-1255"),
            (
                "smartdns",
                "35+dfsg-1ubuntu0.1~esm1",
                UbuntuPro,
                "CVE-2024-24199",
            ),
            ("sudo", "1.9.9-1ubuntu2.6", Free, "USN-8092-1"),
        ],
    );
    check_rows(
        &files[2],
        &[
            (
                "fig2dev",
                "1:3.2.9-3ubuntu0.1~esm1",
                UbuntuPro,
                "CVE-2025-31164",
            ),
            (
                "libgcrypt20",
                "1.12.0-2ubuntu0.1~Fips1~rc11",
                UbuntuPro,
                "CVE-2026-41990",
            ),
            ("linux", "6.8.0-35.35", Free, "CVE-2024-26979"),
            ("linux-aws", "6.8.0-1009.9", Free, "CVE-2024-26979"),
            (
                "linux-gcp-6.14",
                "6.14.0-1011.11~24.04.1",
                Free,
                "CVE-2025-37818",
            ),
            (
                "linux-realtime-6.14",
                "6.14.0-1010.10~24.04.1",
                UbuntuPro,
                "CVE-2025-37818",
            ),
            ("sudo", "1.9.15p5-3ubuntu5.24.04.2", Free, "USN-8092-1"),
        ],
    );
    // The feed names linux-gcp-nvidia and states no fix for it, so it is not there.
    check_rows(
        &files[3],
        &[
            (
                "libsoup2.4",
                "2.74.3-10.1ubuntu5+esm4",
                UbuntuPro,
                "CVE-2026-102560",
            ),
            ("libsoup2.4", "2.74.3-10.1ubuntu4", Free, "CVE-2025-32907"),
            ("libsoup3", "3.6.6-1ubuntu0.2", Free, "CVE-2026-102560"),
            ("linux", "7.0.0-48.48", Free, "CVE-2026-139015"),
            ("linux", "7.0.0-30.30", Free, "CVE-2026-64531 USN-8659-1"),
            (
                "linux-oem-7.0",
                "7.0.0-1011.11",
                Free,
                "CVE-2026-64531 USN-8659-1",
            ),
            ("linux-oem-7.3", "7.3.0-1007.7", Free, "CVE-2026-139015"),
            (
                "linux-realtime",
                "7.0.0-30.30.1",
                Free,
                "CVE-2026-64531 USN-8659-1",
            ),
        ],
    );
    // Folders are members too, and the order of the members does not matter.
    let mut tar = Builder::new(Vec::new());
    let mut folder = header(EntryType::Directory, 0);
    tar.append_data(&mut folder, "osv/usn/", io::empty())
        .unwrap();
    for (path, text) in UBUNTU.iter().rev() {
        let mut header = header(EntryType::Regular, text.len());
        tar.append_data(&mut header, path, text.as_bytes()).unwrap();
    }
    let reversed = xz(&tar.into_inner().unwrap());
    assert_eq!(ubuntu(&reversed, &UBUNTUS), Ok(files));
}

#[test]
fn a_converted_file_goes_through_the_form_and_the_index() {
    let time = "2026-01-02T03:04:05Z";
    let files = [
        debian(DEBIAN, &DEBIANS).unwrap(),
        ubuntu(&excerpt(), &UBUNTUS).unwrap(),
    ]
    .concat();
    let mut fixes = Vec::new();
    for (converted, source, installed) in [
        (&files[0], "linux-signed-amd64", "6.1.187-1"),
        (&files[1], "linux-signed-arm64", "6.12.107-1"),
        // The excerpt has no kernel of this release.
        (&files[2], "sudo", "1.8.31-1ubuntu1.5"),
        (&files[3], "linux-signed-realtime", "5.15.0-1.1"),
        (&files[4], "linux-signed", "6.8.0-31.31"),
        (&files[5], "linux-signed-oem-7.3", "7.3.0-1004.4"),
    ] {
        let id = converted.release.id;
        let bytes = serde_json::to_vec(converted.file.as_ref().unwrap()).unwrap();
        let file = ReleaseFile::parse(&bytes).unwrap();
        let release = ReleaseMeta {
            url: "https://feed.example/data".to_string(),
            fetch_time: time.to_string(),
            feed_time: None,
            data_time: time.to_string(),
            download_sha256: "0".repeat(64),
            file_sha256: "0".repeat(64),
            entries: u32::try_from(file.entries.len()).unwrap(),
        };
        let meta = Meta {
            form_version: FORM_VERSION,
            generation: "20260102T030405Z".to_string(),
            releases: [(id.to_string(), release)].into(),
        };
        let index = AdvisoryIndex::build(file, &meta).unwrap();
        let fresh = index.fresh(index.data_time(), 1).unwrap();
        let found = fresh.fixes_above(source, installed).unwrap();
        let versions = [found.free, found.subscription]
            .concat()
            .iter()
            .map(|e| e.version.clone())
            .collect::<Vec<_>>();
        fixes.push((id, versions.join(" ")));
    }
    assert_eq!(
        fixes,
        [
            ("debian-12", "6.1.190-1"),
            ("debian-13", "6.12.113-1"),
            ("ubuntu-20.04", "1.8.31-1ubuntu1.5+esm1"),
            ("ubuntu-22.04", "5.15.0-1014.14"),
            ("ubuntu-24.04", "6.8.0-35.35"),
            ("ubuntu-26.04", "7.3.0-1007.7"),
        ]
        .map(|(id, versions)| (id, versions.to_string()))
    );
}

// --- The asked releases ----------------------------------------------------------------------

#[test]
fn a_release_that_the_feed_cannot_answer_is_refused_alone() {
    let ids = ["debian-11", "debian-13", "ubuntu-24.04", "debian-13"];
    let files = debian(DEBIAN, &ids).unwrap();
    missing(&files[0].file, "which fixes of debian-11 are free");
    files[1].file.as_ref().unwrap();
    invalid(&files[2].file, "ubuntu-24.04 is not a release of this feed");
    invalid(&files[3].file, "debian-13 is asked twice");
    let answered: Vec<_> = files.iter().map(|f| f.release.id).collect();
    assert_eq!(answered, ids);

    let ids = ["ubuntu-24.04", "debian-11", "ubuntu-24.04"];
    let files = ubuntu(&excerpt(), &ids).unwrap();
    files[0].file.as_ref().unwrap();
    invalid(&files[1].file, "debian-11 is not a release of this feed");
    invalid(&files[2].file, "ubuntu-24.04 is asked twice");

    // Debian 11 stays without an answer when the feed names it.
    let bullseye = DEBIAN.replace("bookworm", "bullseye");
    missing(&debian(&bullseye, &["debian-11"]).unwrap()[0].file, "free");
}

#[test]
fn a_release_that_the_feed_does_not_name_is_missing() {
    let files = debian(&DEBIAN.replace("\"trixie\"", "\"other\""), &DEBIANS).unwrap();
    files[0].file.as_ref().unwrap();
    missing(&files[1].file, "trixie");
    for file in debian("{}", &DEBIANS).unwrap() {
        missing(&file.file, file.release.suite);
    }
    // The feed names the release and has no fix for it.
    let open = r#"{"alpha": {"CVE-2026-1": {"releases": {"trixie": {"status": "open"}}}}}"#;
    missing(&debian(open, &["debian-13"]).unwrap()[0].file, "no entry");
}

#[test]
fn an_ecosystem_that_the_feed_does_not_name_makes_its_release_missing() {
    for (ecosystem, release) in [
        ("Ubuntu:20.04:LTS", 0),
        ("Ubuntu:Pro:FIPS-updates:20.04:LTS", 0),
        ("Ubuntu:Pro:Realtime:22.04:LTS", 1),
        ("Ubuntu:Pro:24.04:LTS", 2),
        ("Ubuntu:26.04:LTS", 3),
        ("Ubuntu:Pro:26.04:LTS", 3),
    ] {
        let records = UBUNTU.map(|(path, text)| {
            let quoted = format!("\"{ecosystem}\"");
            (path, text.replace(&quoted, "\"Ubuntu:18.04:LTS\""))
        });
        let files = ubuntu(&xz(&tar_of(&records)), &UBUNTUS).unwrap();
        for (n, file) in files.iter().enumerate() {
            if n == release {
                missing(&file.file, ecosystem);
            } else {
                file.file.as_ref().unwrap();
            }
        }
    }
}

#[test]
fn an_archive_without_a_live_record_in_each_folder_is_missing() {
    for folder in ["osv/usn/", "osv/cve/"] {
        let others: Vec<_> = UBUNTU
            .into_iter()
            .filter(|(path, _)| !path.starts_with(folder))
            .collect();
        missing(&ubuntu(&xz(&tar_of(&others)), &UBUNTUS), folder);
        // A withdrawn record does not count.
        let mut withdrawn: Vec<_> = others.iter().map(|(p, t)| (*p, t.to_string())).collect();
        let mut gone = record("USN-1-1", json!([fixed(NOBLE, "alpha", "1.0")]));
        gone["withdrawn"] = json!("2026-01-02T03:04:05Z");
        let path = format!("{folder}gone.json");
        withdrawn.push((&path, gone.to_string()));
        missing(&ubuntu(&xz(&tar_of(&withdrawn)), &UBUNTUS), folder);
    }
    missing(
        &ubuntu(&xz(&tar_of::<&str, &str>(&[])), &UBUNTUS),
        "osv/usn/",
    );
}

#[test]
fn an_unknown_ecosystem_refuses_the_release_that_it_names() {
    for (unknown, release) in [
        ("Ubuntu:Pro:Other:24.04:LTS", 2),
        ("Ubuntu:24.04", 2),
        ("Ubuntu:24.04:LTS:for:Other", 2),
        ("Ubuntu:26.04", 3),
        ("Ubuntu:Pro:FIPS-updates:26.04:LTS", 3),
    ] {
        // Also when the entry has no fix.
        let events = json!([{"introduced": "0"}]);
        let new = record("USN-1-1", json!([affected(unknown, "alpha", events)]));
        let files = ubuntu(&excerpt_and(&[(NEW, new.clone())]), &UBUNTUS).unwrap();
        for (n, file) in files.iter().enumerate() {
            if n == release {
                invalid(&file.file, &format!("unknown ecosystem {unknown}"));
            } else {
                file.file.as_ref().unwrap();
            }
        }
        // A withdrawn record is left out before its ecosystems are read.
        let mut gone = new;
        for time in ["2026-01-02T03:04:05Z", "2026-01-02T03:04:05.123456Z"] {
            gone["withdrawn"] = json!(time);
            let files = ubuntu(&excerpt_and(&[(NEW, gone.clone())]), &UBUNTUS).unwrap();
            assert_eq!(Ok(files), ubuntu(&excerpt(), &UBUNTUS));
        }
    }
    let other = json!([
        fixed("Ubuntu:18.04:LTS", "alpha", "1.0"),
        fixed("Ubuntu:25.10", "alpha", "1.0"),
        fixed("Ubuntu:24.10", "alpha", "1.0"),
    ]);
    let files = ubuntu(&excerpt_and(&[(NEW, record("USN-1-1", other))]), &UBUNTUS);
    assert_eq!(files, ubuntu(&excerpt(), &UBUNTUS));
}

// --- Malformed Debian data -------------------------------------------------------------------

/// A feed with a good state for bookworm and `state` for trixie.
fn trixie(state: &str) -> String {
    let good = r#"{"status": "resolved", "fixed_version": "1.0-1", "urgency": "low"}"#;
    format!(
        r#"{{"alpha": {{"CVE-2026-1": {{"releases": {{"bookworm": {good}, "trixie": {state}}}}}}}}}"#
    )
}

#[test]
fn a_malformed_debian_state_refuses_its_release_only() {
    for (state, says) in [
        (
            r#"{"status": "fixed", "fixed_version": "1.0"}"#,
            "unknown status fixed",
        ),
        (r#"{"status": "", "urgency": "low"}"#, "unknown status"),
        (r#"{"fixed_version": "1.0", "urgency": "low"}"#, "status"),
        (r#"{"status": null}"#, "null"),
        (
            r#"{"status": "resolved", "urgency": "low"}"#,
            "without a fixed version",
        ),
        (
            r#"{"status": "resolved", "fixed_version": null, "urgency": "low"}"#,
            "null",
        ),
        (
            r#"{"status": "resolved", "fixed_version": 1, "urgency": "low"}"#,
            "expected a string",
        ),
        (
            r#"{"status": "resolved", "fixed_version": "1.0"}"#,
            "without an urgency",
        ),
        (
            r#"{"status": "resolved", "fixed_version": "1.0", "urgency": null}"#,
            "null",
        ),
        (
            r#"{"status": "open", "fixed_version": "1.0", "urgency": "low"}"#,
            "open with the fixed version 1.0",
        ),
        (r#"{"status": "open", "fixed_version": "0"}"#, "open with"),
        (r#"{"status": "open", "fixed_version": null}"#, "null"),
        (
            r#"{"status": "undetermined", "fixed_version": "1.0"}"#,
            "undetermined with",
        ),
        (
            r#"{"status": "undetermined", "fixed_version": null}"#,
            "null",
        ),
        (
            r#"{"status": "resolved", "fixed_version": "1.0_1", "urgency": "low"}"#,
            "bad version of alpha: 1.0_1",
        ),
        (
            r#"{"status": "resolved", "fixed_version": "", "urgency": "low"}"#,
            "bad version",
        ),
        (r#"{"status": "open", "status": "open"}"#, "duplicate"),
        ("null", "the state of alpha CVE-2026-1: not an object"),
        (r#"["open"]"#, "not an object"),
        (r#""resolved""#, "not an object"),
    ] {
        let files = debian(&trixie(state), &DEBIANS).unwrap();
        check_rows(&files[0], &[("alpha", "1.0-1", Free, "CVE-2026-1")]);
        invalid(&files[1].file, says);
        // Another release than the asked one can hold anything.
        debian(&trixie(state), &["debian-12"]).unwrap()[0]
            .file
            .as_ref()
            .unwrap();
    }
    // `0` needs no urgency, because the release was never affected.
    let never = trixie(r#"{"status": "resolved", "fixed_version": "0"}"#);
    missing(&debian(&never, &DEBIANS).unwrap()[1].file, "no entry");
}

#[test]
fn an_empty_debian_revision_is_no_revision() {
    let state = |version: &str| {
        trixie(&format!(
            r#"{{"status": "resolved", "fixed_version": "{version}", "urgency": "low"}}"#
        ))
    };
    for (version, read) in [("2.0-", "2.0"), ("1:2.0+dfsg-", "1:2.0+dfsg")] {
        let files = debian(&state(version), &DEBIANS).unwrap();
        check_rows(&files[1], &[("alpha", read, Free, "CVE-2026-1")]);
    }
    // Without its last `-`, each of these is another version, or none.
    for version in ["2.0-1-", "2.0--", "-", "1:-", "2.0 -"] {
        let files = debian(&state(version), &DEBIANS).unwrap();
        invalid(&files[1].file, "bad version of alpha");
    }
}

#[test]
fn a_debian_source_or_id_outside_the_form_refuses_its_release() {
    let good = trixie(r#"{"status": "open"}"#);
    for (from, to, says) in [
        ("alpha", "Alpha", "bad source name Alpha"),
        ("CVE-2026-1", "2026-1", "bad advisory id"),
    ] {
        let files = debian(&good.replace(from, to), &DEBIANS).unwrap();
        invalid(&files[0].file, says);
        missing(&files[1].file, "no entry");
    }
}

#[test]
fn a_malformed_debian_feed_gives_no_file() {
    for (feed, says) in [
        ("", "EOF"),
        ("[]", "an object of source packages"),
        ("null", "an object of source packages"),
        (r#"{"alpha": []}"#, "an object of CVEs"),
        (r#"{"alpha": null}"#, "an object of CVEs"),
        (
            r#"{"alpha": {"CVE-2026-1": {}}}"#,
            "missing field `releases`",
        ),
        (r#"{"alpha": {"CVE-2026-1": []}}"#, "an object of one CVE"),
        (
            r#"{"alpha": {"CVE-2026-1": {"releases": {}, "releases": {}}}}"#,
            "duplicate field `releases`",
        ),
        (
            r#"{"alpha": {"CVE-2026-1": {"releases": null}}}"#,
            "an object of releases",
        ),
        (
            r#"{"alpha": {"CVE-2026-1": {"releases": []}}}"#,
            "an object of releases",
        ),
        (r#"{"alpha": {"CVE-2026-1": {"releases": {}}},}"#, "comma"),
    ] {
        invalid(&debian(feed, &DEBIANS), says);
    }
    for after in ["{}", "x", "\0", DEBIAN] {
        invalid(&debian(&format!("{DEBIAN}{after}"), &DEBIANS), "trailing");
    }
    let whole = trixie(r#"{"status": "open"}"#);
    for cut in 0..whole.len() {
        invalid(&debian(&whole[..cut], &DEBIANS), "the Debian feed: ");
    }
    invalid(&debian::convert(&b"{\"\xff\": {}}"[..], &[]), "unicode");
}

#[test]
fn a_debian_state_that_nobody_asked_for_is_skipped() {
    let good = r#"{"status": "resolved", "fixed_version": "1.0", "urgency": "low"}"#;
    let others = (0..10_000).map(|n| format!(r#""r{n}": [{n}, null], "#));
    let feed = format!(
        r#"{{"alpha": {{"CVE-1-1": {{"releases": {{{}"trixie": {good}}}}}}}}}"#,
        others.collect::<String>()
    );
    let files = debian(&feed, &["debian-13"]).unwrap();
    check_rows(&files[0], &[("alpha", "1.0", Free, "CVE-1-1")]);
    // The same state of an asked release is an error of that release.
    let asked = feed.replace("\"r5\"", "\"bookworm\"");
    let files = debian(&asked, &DEBIANS).unwrap();
    invalid(&files[0].file, "not an object");
    files[1].file.as_ref().unwrap();
}

#[test]
fn a_repeated_debian_key_loses_no_fix() {
    let state = |version: &str| {
        format!(r#"{{"status": "resolved", "fixed_version": "{version}", "urgency": "low"}}"#)
    };
    let (a, b) = (state("1.0"), state("1.1"));
    let releases = |state: &str| format!(r#"{{"releases": {{"trixie": {state}}}}}"#);
    let (ra, rb) = (releases(&a), releases(&b));
    for feed in [
        format!(r#"{{"alpha": {{"CVE-1-1": {ra}}}, "alpha": {{"CVE-1-1": {rb}}}}}"#),
        format!(r#"{{"alpha": {{"CVE-1-1": {ra}, "CVE-1-1": {rb}}}}}"#),
        format!(r#"{{"alpha": {{"CVE-1-1": {{"releases": {{"trixie": {a}, "trixie": {b}}}}}}}}}"#),
    ] {
        check_rows(
            &debian(&feed, &["debian-13"]).unwrap()[0],
            &[
                ("alpha", "1.1", Free, "CVE-1-1"),
                ("alpha", "1.0", Free, "CVE-1-1"),
            ],
        );
    }
}

// --- Malformed Ubuntu records ----------------------------------------------------------------

#[test]
fn a_malformed_ubuntu_entry_refuses_its_release_only() {
    let ranges =
        |ranges: Value| json!({"package": {"ecosystem": NOBLE, "name": "alpha"}, "ranges": ranges});
    let events = |events: Value| affected(NOBLE, "alpha", events);
    let good = json!([{"introduced": "0"}, {"fixed": "1.0"}]);
    for (entry, says) in [
        (
            json!({"package": {"ecosystem": NOBLE, "name": "alpha"}}),
            "ranges of alpha: none",
        ),
        (ranges(Value::Null), "ranges of alpha: none"),
        (ranges(json!([])), "ranges of alpha: none"),
        (ranges(json!({})), "ranges of alpha"),
        (ranges(json!([{"events": good}])), "type"),
        (ranges(json!([{"type": "ECOSYSTEM"}])), "events"),
        (
            ranges(json!([{"type": "GIT", "events": good}])),
            "unknown type GIT",
        ),
        (
            ranges(json!([
                {"type": "ECOSYSTEM", "events": good},
                {"type": "SEMVER", "events": good},
            ])),
            "unknown type SEMVER",
        ),
        (events(json!([])), "no event"),
        (events(Value::Null), "null"),
        (events(json!([{}])), "ranges of alpha"),
        (events(json!([{"introduced": "0"}, {}])), "ranges of alpha"),
        (events(json!([{"fixed": null}])), "null"),
        (events(json!([{"introduced": null}])), "null"),
        (events(json!([{"fixed": 1}])), "expected a string"),
        (
            events(json!([{"introduced": "0", "fixed": "1.0"}])),
            "ranges of alpha",
        ),
        (events(json!([{"last_affected": "1.0"}])), "last_affected"),
        (events(json!([{"limit": "1.0"}])), "limit"),
        (events(json!(["fixed"])), "ranges of alpha"),
        (fixed(NOBLE, "alpha", ""), "bad version of alpha"),
        (
            fixed(NOBLE, "alpha", "1.0 1"),
            "bad version of alpha: 1.0 1",
        ),
        (fixed(NOBLE, "Alpha", "1.0"), "bad source name Alpha"),
    ] {
        let new = excerpt_and(&[(NEW, record("USN-1-1", json!([entry])))]);
        let files = ubuntu(&new, &UBUNTUS).unwrap();
        files[0].file.as_ref().unwrap();
        files[1].file.as_ref().unwrap();
        invalid(&files[2].file, says);
    }
}

#[test]
fn an_ubuntu_id_loses_its_prefix_and_is_checked() {
    let ids = |id: &str, upstream: Value| {
        let mut new = record(id, json!([fixed(NOBLE, "alpha", "1.0")]));
        new["upstream"] = upstream;
        let mut files = ubuntu(&excerpt_and(&[(NEW, new)]), &["ubuntu-24.04"]).unwrap();
        files.remove(0).file.map(|file| file.entries[0].ids.clone())
    };
    assert_eq!(ids("UBUNTU-CVE-1-1", json!([])).unwrap(), ["CVE-1-1"]);
    let upstream = json!(["UBUNTU-CVE-1-2", "CVE-1-1", "UBUNTU-CVE-1-1"]);
    assert_eq!(
        ids("USN-1-1", upstream).unwrap(),
        ["CVE-1-1", "CVE-1-2", "USN-1-1"]
    );
    for (id, upstream) in [
        ("", json!([])),
        ("UBUNTU-", json!([])),
        ("USN 1", json!([])),
        ("USN-1-1", json!([""])),
        ("USN-1-1", json!(["UBUNTU-UBUNTU-CVE-1-1", "cve-1-1"])),
    ] {
        invalid(&ids(id, upstream), "bad advisory id of alpha 1.0");
    }
}

#[test]
fn a_malformed_ubuntu_record_gives_no_file() {
    let good = record("USN-1-1", json!([fixed(NOBLE, "alpha", "1.0")]));
    let with = |key: &str, value: Value| {
        let mut record = good.clone();
        record[key] = value;
        record.to_string()
    };
    let without = |key: &str| {
        let mut record = good.clone();
        record.as_object_mut().unwrap().remove(key);
        record.to_string()
    };
    for (text, says) in [
        (String::new(), "EOF"),
        ("{".to_string(), "EOF"),
        ("[]".to_string(), "struct Record"),
        (format!("{good}{good}"), "trailing"),
        (without("id"), "id"),
        (without("affected"), "affected"),
        (with("affected", Value::Null), "null"),
        (with("affected", json!([{"ranges": []}])), "package"),
        (
            with("affected", json!([{"package": {"name": "a"}}])),
            "ecosystem",
        ),
        (
            with("affected", json!([{"package": {"ecosystem": NOBLE}}])),
            "name",
        ),
        (with("upstream", json!([1])), "expected a string"),
        (with("withdrawn", json!(false)), "expected a string"),
        (with("withdrawn", json!("")), "bad withdrawn time"),
        (with("withdrawn", json!("no")), "bad withdrawn time no"),
        (
            with("withdrawn", json!("2026-01-02T03:04:05.Z")),
            "bad withdrawn time",
        ),
    ] {
        let mut files: Vec<(&str, String)> = UBUNTU.map(|(p, t)| (p, t.to_string())).to_vec();
        files.push((NEW, text));
        let result = ubuntu(&xz(&tar_of(&files)), &UBUNTUS);
        invalid(&result, says);
        invalid(&result, NEW);
    }
    // `null` is the same as no withdrawal.
    let mut files: Vec<(&str, String)> = UBUNTU.map(|(p, t)| (p, t.to_string())).to_vec();
    files.push((NEW, with("withdrawn", Value::Null)));
    let files = ubuntu(&xz(&tar_of(&files)), &["ubuntu-24.04"]).unwrap();
    assert_eq!(rows(&files[0])[0].0, "alpha");
}

// --- Damaged archives ------------------------------------------------------------------------

/// A tar of three members, with one record in each folder that counts.
fn small_tar() -> Vec<u8> {
    let cve = record("UBUNTU-CVE-1-1", json!([fixed(NOBLE, "alpha", "1.0")]));
    let usn = record("USN-1-1", json!([fixed(NOBLE, "alpha", "1.0")]));
    tar_of(&[
        ("osv/cve/2026/a.json", cve.to_string()),
        ("osv/lsn/b.json", "not read".to_string()),
        ("osv/usn/c.json", usn.to_string()),
    ])
}

#[test]
fn a_damaged_xz_gives_no_file() {
    let whole = xz(&small_tar());
    ubuntu(&whole, &UBUNTUS).unwrap();
    for cut in 0..whole.len() {
        invalid(&ubuntu(&whole[..cut], &UBUNTUS), "the Ubuntu feed");
    }
    for place in 0..whole.len() {
        for flip in [0x01, 0x80, 0xff] {
            let mut damaged = whole.clone();
            damaged[place] ^= flip;
            let result = ubuntu(&damaged, &UBUNTUS);
            assert!(result.is_err(), "byte {place} with {flip:#x}: {result:?}");
        }
    }
    for after in [&b"x"[..], b"more", b"\0", &whole[..20]] {
        invalid(
            &ubuntu(&[&whole, after].concat(), &UBUNTUS),
            "the Ubuntu feed",
        );
    }
    invalid(&ubuntu(DEBIAN.as_bytes(), &UBUNTUS), "the Ubuntu feed");
}

#[test]
fn a_tar_that_stops_early_gives_no_file() {
    let whole = small_tar();
    // Three members of a header and one block, and the two blocks of the end marker. `tar` can
    // add more zeros after them.
    let marker = 3 * 2 * 512;
    assert!(whole.len() >= marker + 1024);
    assert!(whole[marker..].iter().all(|b| *b == 0));
    for cut in [
        0,
        100,
        512,
        600,
        1024,
        2048,
        marker - 512,
        marker - 1,
        marker,
        marker + 100,
        marker + 512,
        marker + 1023,
    ] {
        invalid(&ubuntu(&xz(&whole[..cut]), &UBUNTUS), "the Ubuntu feed");
    }
    for end in [marker + 1024, whole.len()] {
        ubuntu(&xz(&whole[..end]), &UBUNTUS).unwrap();
    }
    let zeros = [&whole[..], &[0; 5000]].concat();
    ubuntu(&xz(&zeros), &UBUNTUS).unwrap();
    for after in [&b"x"[..], &whole] {
        let more = xz(&[&whole, after].concat());
        invalid(&ubuntu(&more, &UBUNTUS), "data after its end");
    }
}

#[test]
fn an_unexpected_member_gives_no_file() {
    let text = record("USN-1-1", json!([])).to_string();
    let with_member = |kind: EntryType, path: &str| {
        let mut tar = Builder::new(Vec::new());
        for (path, text) in UBUNTU {
            let mut header = header(EntryType::Regular, text.len());
            tar.append_data(&mut header, path, text.as_bytes()).unwrap();
        }
        let mut header = header(kind, text.len());
        header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
        header.set_cksum();
        tar.append(&header, text.as_bytes()).unwrap();
        ubuntu(&xz(&tar.into_inner().unwrap()), &UBUNTUS)
    };
    with_member(EntryType::Regular, NEW).unwrap();
    for kind in [
        EntryType::Symlink,
        EntryType::Link,
        EntryType::Fifo,
        EntryType::GNULongName,
        EntryType::GNULongLink,
        EntryType::GNUSparse,
        EntryType::XHeader,
        EntryType::XGlobalHeader,
    ] {
        for path in [NEW, "osv/lsn/LSN-1-1.json"] {
            invalid(&with_member(kind, path), "unexpected member");
        }
    }
    for path in [
        "USN-1-1.json",
        "osv/USN-1-1.json",
        "osv/other/USN-1-1.json",
        "osv/usn",
        "./osv/usn/USN-1-1.json",
        "/osv/usn/USN-1-1.json",
        "OSV/usn/USN-1-1.json",
    ] {
        invalid(&with_member(EntryType::Regular, path), "unexpected member");
    }

    // A folder has no data. Without this check, the record in it would be lost.
    for path in [NEW, "osv/usn/", "other/"] {
        invalid(
            &with_member(EntryType::Directory, path),
            "a folder with data",
        );
    }

    // A path over 100 bytes comes as a member of its own type before the file.
    let long = format!("osv/usn/{}.json", "a".repeat(200));
    let mut files = UBUNTU.map(|(path, text)| (path.to_string(), text)).to_vec();
    files.push((long, &text));
    invalid(&ubuntu(&xz(&tar_of(&files)), &UBUNTUS), "unexpected member");
}

/// A reader that gives its bytes a few at a time and then fails. Every other read is interrupted,
/// which is no failure.
struct Failing<'a> {
    bytes: &'a [u8],
    interrupted: bool,
}

impl Read for Failing<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        if self.bytes.is_empty() {
            return Err(io::Error::new(ErrorKind::ConnectionReset, "reset"));
        }
        let size = buffer.len().min(7);
        self.bytes.read(&mut buffer[..size])
    }
}

#[test]
fn a_reader_that_fails_gives_no_file() {
    let archive = xz(&small_tar());
    let failing = |bytes| Failing {
        bytes,
        interrupted: false,
    };
    for bytes in [&archive[..], &archive[..archive.len() / 2], &[]] {
        invalid(
            &ubuntu::convert(failing(bytes), &releases(&UBUNTUS)),
            "reset",
        );
    }
    let debians = releases(&DEBIANS);
    for bytes in [DEBIAN, &DEBIAN[..DEBIAN.len() / 2], ""] {
        invalid(
            &debian::convert(failing(bytes.as_bytes()), &debians),
            "reset",
        );
    }
}

// --- Merge and depth -------------------------------------------------------------------------

#[test]
fn two_spellings_of_one_version_are_one_entry() {
    for (versions, first) in [
        (["1.0-1", "0:1.0-1"], "1.0-1"),
        (["1.0-1", "1.0-01"], "1.0-1"),
        (["1.0", "1.0-0"], "1.0"),
        // Both have the same length, so the first in byte order stays.
        (["1.00-1", "1.0-01"], "1.0-01"),
    ] {
        for [a, b] in [versions, [versions[1], versions[0]]] {
            let state = |v: &str| json!({"releases": {"trixie": {"status": "resolved", "fixed_version": v, "urgency": "low"}}});
            let feed = json!({"alpha": {"CVE-1-1": state(a), "CVE-1-2": state(b)}});
            check_rows(
                &debian(&feed.to_string(), &["debian-13"]).unwrap()[0],
                &[("alpha", first, Free, "CVE-1-1 CVE-1-2")],
            );
            let pro = "Ubuntu:Pro:24.04:LTS";
            let one = record(
                "USN-1-1",
                json!([fixed(NOBLE, "alpha", a), fixed(pro, "alpha", b)]),
            );
            let two = record("USN-1-2", json!([fixed(NOBLE, "alpha", b)]));
            let more = excerpt_and(&[(NEW, one), ("osv/usn/USN-1-2.json", two)]);
            let files = ubuntu(&more, &["ubuntu-24.04"]).unwrap();
            assert_eq!(
                rows(&files[0])[..2],
                [
                    ("alpha", first, Free, "USN-1-1 USN-1-2".to_string()),
                    ("alpha", b, UbuntuPro, "USN-1-1".to_string()),
                ]
            );
        }
    }
}

#[test]
fn a_deep_value_that_is_not_read_does_no_harm() {
    let deep = format!("{}{}", "[".repeat(1_000_000), "]".repeat(1_000_000));
    let state = format!(
        r#"{{"status": "resolved", "fixed_version": "1.0", "urgency": "low", "x": {deep}}}"#
    );
    let feed = trixie(&state).replace(r#""releases""#, &format!(r#""x": {deep}, "releases""#));
    let files = debian(&feed, &DEBIANS).unwrap();
    check_rows(&files[1], &[("alpha", "1.0", Free, "CVE-2026-1")]);

    let entry = fixed(NOBLE, "alpha", "1.0").to_string();
    let entry = entry.replacen('{', &format!(r#"{{"x": {deep}, "#), 1);
    let entry = entry.replace(r#""events""#, &format!(r#""x": {deep}, "events""#));
    let text = format!(r#"{{"x": {deep}, "id": "USN-1-1", "affected": [{entry}]}}"#);
    let mut records: Vec<(&str, &str)> = UBUNTU.to_vec();
    records.push((NEW, &text));
    let files = ubuntu(&xz(&tar_of(&records)), &["ubuntu-24.04"]).unwrap();
    assert_eq!(rows(&files[0])[0].0, "alpha");

    // In a value that is read, the depth is an error of the type.
    invalid(&debian(&deep, &DEBIANS), "an object of source packages");
}
