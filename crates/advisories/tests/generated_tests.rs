//! The readers of the advisory data on generated input. CONTRIBUTING.md, "Add a reader", says how
//! to add one and how to run more inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use advisories::aliases::signed_kernel;
use advisories::config::AdvisoriesConfig;
use advisories::convert::Converted;
use advisories::form::{
    AdvisoryFile, Channel, DataError, FORM_VERSION, Meta, RPM_FORM_VERSION, ReleaseFile,
};
use advisories::index::AdvisoryIndex;
use advisories::releases::{Feed, RELEASES, Release, by_id};
use advisories::rpm::Module;
use advisories::{debian, ubuntu};
use generated_input::proptest::collection::vec;
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::select;
use generated_input::{check, edited, read, seeds};
use lzma_rust2::{XzOptions, XzWriter};
use serde_json::{Value, json};
use tar::{Builder, Header};

/// The inputs of each property. Not below 256, so that a rare form still comes up.
const CASES: u32 = 256;

/// The most built records of a feed and entries of a file. The readers take them one by one.
const RECORDS: usize = 8;

const DAY: u64 = 86_400;
/// The data time of [`meta`]: 2026-12-01T00:00:00Z.
const DATA_TIME: u64 = 1_796_083_200;

fn releases(ids: &[&str]) -> Vec<&'static Release> {
    ids.iter().map(|id| by_id(id).expect("a release")).collect()
}

fn fixtures(folder: &str) -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    seeds(&root.join(folder))
}

const FEED: &str = include_str!("fixtures/debian-tracker.json");

/// The records of the Ubuntu feed, each with its path in the archive.
fn records() -> Vec<(String, String)> {
    let mut records = Vec::new();
    for folder in ["lsn", "usn"] {
        let files = fixtures(&format!("osv/{folder}")).into_iter();
        records.extend(files.map(|(name, text)| (format!("osv/{folder}/{name}"), text)));
    }
    for year in 2020..=2026 {
        let files = fixtures(&format!("osv/cve/{year}")).into_iter();
        records.extend(files.map(|(name, text)| (format!("osv/cve/{year}/{name}"), text)));
    }
    records
}

fn archive(records: &[(String, String)]) -> Vec<u8> {
    let mut tar = Builder::new(Vec::new());
    for (path, text) in records {
        let mut header = Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, text.as_bytes())
            .expect("append");
    }
    let bytes = tar.into_inner().expect("a tar");
    let mut writer = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).expect("a writer");
    writer.write_all(&bytes).expect("write");
    writer.finish().expect("an archive")
}

/// Each file that a converter gives passes the reader of the files.
fn check_files(files: &Result<Vec<Converted>, DataError>) {
    for converted in files.iter().flatten() {
        if let Ok(file) = &converted.file {
            let bytes = serde_json::to_vec(file).expect("JSON");
            assert_eq!(ReleaseFile::parse(&bytes).as_ref(), Ok(file));
        }
    }
}

// --- Edited fixtures --------------------------------------------------------------------------

#[test]
fn edited_debian_feed() {
    let asked = releases(&["debian-12", "debian-13"]);
    check(CASES, edited(vec![FEED.to_string()]), |text| {
        check_files(&read("debian::convert", &text, || {
            debian::convert(text.as_bytes(), &asked)
        }));
        Ok(())
    });
}

#[test]
fn edited_ubuntu_feed() {
    let asked = releases(&[
        "ubuntu-20.04",
        "ubuntu-22.04",
        "ubuntu-24.04",
        "ubuntu-26.04",
    ]);
    let records = records();
    let texts = records.iter().map(|(_, text)| text.clone()).collect();
    check(CASES, (0..records.len(), edited(texts)), |(at, text)| {
        let mut records = records.clone();
        records[at].1.clone_from(&text);
        let feed = archive(&records);
        let input = format!("{}\n{text}", records[at].0);
        check_files(&read("ubuntu::convert", &input, || {
            ubuntu::convert(&feed[..], &asked)
        }));
        Ok(())
    });
}

/// A release file with these entries, each a source, a number for its version and a channel.
fn release_file(release: &str, entries: &[(String, u32, &str)]) -> Value {
    let entry = |(source, n, channel): &(String, u32, &str)| json!({"source": source, "version": format!("{n}-1"), "channel": channel, "ids": ["CVE-2026-1"]});
    let entries: Vec<Value> = entries.iter().map(entry).collect();
    json!({"form_version": FORM_VERSION, "release": release, "entries": entries})
}

/// A package, its stream of the module `nodejs` or none, its epoch and a number for its version.
type RpmFix<'a> = (&'a str, Option<&'a str>, u32, u32);

fn rpm_version(stream: Option<&str>, epoch: u32, n: u32) -> String {
    let build = if stream.is_some() { ".module_el9" } else { "" };
    format!("{epoch}:{n}-1{build}")
}

fn rpm_file(complete: bool, fixes: &[RpmFix]) -> Value {
    let entry = |(package, stream, epoch, n): &RpmFix| {
        let module = stream.map(|stream| json!({"name": "nodejs", "stream": stream}));
        json!({"package": package, "version": rpm_version(*stream, *epoch, *n), "module": module, "ids": ["CVE-2026-1"]})
    };
    let entries: Vec<Value> = fixes.iter().map(entry).collect();
    json!({"form_version": RPM_FORM_VERSION, "release": "rocky-9", "complete": complete, "credits": ["Made-up data"], "entries": entries})
}

fn nodejs(stream: &str) -> Module {
    Module {
        name: "nodejs".to_string(),
        stream: stream.to_string(),
    }
}

fn meta(release: &str, entries: usize) -> Value {
    json!({
        "form_version": FORM_VERSION,
        "generation": "20261201T000000Z",
        "releases": {release: {
            "url": "https://feed.example/data",
            "fetch_time": "2026-12-02T00:00:00Z",
            "feed_time": "2026-12-01T00:00:00Z",
            "data_time": "2026-12-01T00:00:00Z",
            "download_sha256": "a".repeat(64),
            "file_sha256": "b".repeat(64),
            "entries": entries,
        }},
    })
}

#[test]
fn edited_own_files() {
    let entries = [
        ("sudo".to_string(), 1, "free"),
        ("sudo".to_string(), 2, "ubuntu-pro"),
    ];
    let pretty = |value: &Value| serde_json::to_string_pretty(value).expect("JSON");
    let file = pretty(&release_file("ubuntu-24.04", &entries));
    let meta = pretty(&meta("ubuntu-24.04", 2));
    check(
        CASES,
        (edited(vec![file]), edited(vec![meta])),
        |(file, meta)| {
            let input = format!("{file}\n--- meta.json\n{meta}");
            let release = read("ReleaseFile", &input, || {
                ReleaseFile::parse(file.as_bytes())
            });
            let meta = read("Meta", &input, || Meta::parse(meta.as_bytes()));
            if let (Ok(release), Ok(meta)) = (release, meta) {
                read("AdvisoryIndex", &input, || {
                    let index = AdvisoryIndex::build(release.clone(), &meta)?;
                    let fresh = index.fresh(DATA_TIME, 7)?;
                    fresh.fixes_above("sudo", "1-1").map(|f| format!("{f:?}"))
                })
                .ok();
            }
            Ok(())
        },
    );
}

#[test]
fn edited_rpm_files() {
    let fixes = [("sudo", None, 0, 1), ("node", Some("18"), 1, 2)];
    let pretty = |value: &Value| serde_json::to_string_pretty(value).expect("JSON");
    let files = [true, false].map(|complete| pretty(&rpm_file(complete, &fixes)));
    let meta = Meta::parse(meta("rocky-9", 2).to_string().as_bytes()).expect("a meta.json");
    check(CASES, edited(files.to_vec()), |text| {
        let file = read("AdvisoryFile", &text, || {
            AdvisoryFile::parse(text.as_bytes())
        });
        if let Ok(file) = file {
            read("AdvisoryIndex", &text, || {
                let index = AdvisoryIndex::build(file.clone(), &meta)?;
                let fresh = index.fresh(DATA_TIME, 7)?;
                let sudo = fresh.rpm_fixes_above("sudo", None, "0:1-1");
                let node = fresh.rpm_fixes_above("node", Some(&nodejs("18")), "1:1-1.module_el9");
                Ok::<_, DataError>(format!("{sudo:?} {node:?}"))
            })
            .ok();
        }
        Ok(())
    });
}

const CONFIG: &str = "max_age_days = 7
feed_dir = \"/var/lib/feed\"

[[sources]]
release = \"debian-13\"
format = \"debian-tracker\"
url = \"https://feed.example/debian.json\"

[[sources]]
release = \"ubuntu-24.04\"
format = \"ubuntu-osv\"
url = \"https://feed.example/osv.tar.xz\"
";

fn config(text: &str) -> Option<Result<AdvisoriesConfig, String>> {
    let table: toml::Table = text.parse().ok()?;
    let result = read("AdvisoriesConfig", text, || {
        AdvisoriesConfig::from_table(table.clone())
    });
    Some(result.map_err(|e| e.to_string()))
}

#[test]
fn edited_config() {
    assert!(config(CONFIG).is_some_and(|c| c.is_ok()));
    check(CASES, edited(vec![CONFIG.to_string()]), |text| {
        if let Some(Err(error)) = config(&text) {
            prop_assert!(error.len() <= 200 && !error.contains('\n'), "{}", error);
        }
        Ok(())
    });
}

// --- Built input ------------------------------------------------------------------------------

/// The versions are numbers, so the order of the entries is known without a comparison of
/// versions.
#[test]
fn index_every_fix_above_the_installed_version_is_there() {
    let entry = (select(&["sudo", "curl", "zlib"][..]), 1..50_u32);
    let time = (0..60 * DAY, 1..40_u32);
    let strategy = (vec(entry, 1..RECORDS), 0..50_u32, time);
    check(CASES, strategy, |(entries, installed, (age, max_age))| {
        let unique: BTreeSet<(&str, u32)> = entries.into_iter().collect();
        let entries: Vec<(String, u32, &str)> = unique
            .iter()
            .map(|(source, n)| (source.to_string(), *n, "free"))
            .collect();
        let file = release_file("debian-13", &entries).to_string();
        let meta = meta("debian-13", entries.len()).to_string();
        let input = format!("{file}\n{meta}\ninstalled {installed}, age {age} of {max_age} days");
        let found = read("AdvisoryIndex", &input, || {
            let file = ReleaseFile::parse(file.as_bytes())?;
            let index = AdvisoryIndex::build(file, &Meta::parse(meta.as_bytes())?)?;
            let fixes = index.fresh(DATA_TIME + age, max_age)?;
            let fixes = fixes.fixes_above("sudo", &format!("{installed}-1"))?;
            let versions = fixes.free.iter().map(|e| e.version.clone());
            Ok::<_, DataError>(versions.collect::<Vec<_>>())
        });
        if age > u64::from(max_age) * DAY {
            prop_assert!(
                matches!(found, Err(DataError::Stale(_))),
                "{:?} {}",
                found,
                input
            );
            return Ok(());
        }
        let above = unique
            .iter()
            .rev()
            .filter(|(source, n)| *source == "sudo" && *n > installed);
        let want: Vec<String> = above.map(|(_, n)| format!("{n}-1")).collect();
        prop_assert_eq!(found, Ok(want), "{}", input);
        Ok(())
    });
}

/// The epochs and the versions are numbers, so the order of the entries is known without a
/// comparison of versions.
#[test]
fn rpm_index_every_fix_of_the_stream_is_there_and_gaps_never_give_an_empty_list() {
    let stream = || select(&[None, Some("18"), Some("20")][..]);
    let entry = (
        select(&["sudo", "node", "zlib"][..]),
        stream(),
        0..3_u32,
        1..9_u32,
    );
    let installed = (stream(), 0..3_u32, 0..9_u32);
    let strategy = (vec(entry, 1..RECORDS), installed, any::<bool>());
    check(CASES, strategy, |(fixes, (stream, epoch, n), complete)| {
        let unique: BTreeSet<RpmFix> = fixes.into_iter().collect();
        let fixes: Vec<RpmFix> = unique.iter().copied().collect();
        let file = rpm_file(complete, &fixes).to_string();
        let meta = meta("rocky-9", fixes.len()).to_string();
        let installed = rpm_version(stream, epoch, n);
        let input = format!("{file}\n{meta}\ninstalled {installed} of {stream:?}");
        let found = read("AdvisoryIndex", &input, || {
            let file = AdvisoryFile::parse(file.as_bytes())?;
            let index = AdvisoryIndex::build(file, &Meta::parse(meta.as_bytes())?)?;
            let fresh = index.fresh(DATA_TIME, 7)?;
            let fixes = fresh.rpm_fixes_above("sudo", stream.map(nodejs).as_ref(), &installed)?;
            Ok::<_, DataError>(fixes.iter().map(|e| e.version.clone()).collect::<Vec<_>>())
        });
        let of_package = || unique.iter().filter(|fix| fix.0 == "sudo");
        let of_stream = || of_package().filter(|fix| fix.1 == stream);
        let above = of_stream().rev().filter(|fix| (fix.2, fix.3) > (epoch, n));
        let want: Vec<String> = above.map(|fix| rpm_version(fix.1, fix.2, fix.3)).collect();
        let other_streams = of_package().count() > 0 && of_stream().count() == 0;
        if other_streams || (want.is_empty() && !complete) {
            let missing = matches!(found, Err(DataError::Missing(_)));
            prop_assert!(missing, "{:?} {}", found, input);
        } else {
            prop_assert_eq!(found, Ok(want), "{}", input);
        }
        Ok(())
    });
}

#[test]
fn an_unknown_key_or_form_version_is_an_error() {
    let places = &["", "/entries/0", "/releases/debian-13"][..];
    let strategy = (select(places), "[a-z_]{1,12}", 0..5_u32);
    check(CASES, strategy, |(place, key, version)| {
        let entries = [("sudo".to_string(), 1, "free")];
        for (is_meta, mut value) in [
            (false, release_file("debian-13", &entries)),
            (true, meta("debian-13", 1)),
        ] {
            let parse = |value: &Value| {
                let text = value.to_string();
                read("form", &text, || match is_meta {
                    true => Meta::parse(text.as_bytes()).map(|_| ()),
                    false => ReleaseFile::parse(text.as_bytes()).map(|_| ()),
                })
            };
            prop_assert_eq!(parse(&value), Ok(()));
            let mut later = value.clone();
            later["form_version"] = json!(version);
            let known = version == FORM_VERSION;
            prop_assert_eq!(parse(&later).is_ok(), known, "{}", later);
            let object = value.pointer_mut(place).and_then(Value::as_object_mut);
            if let Some(object) = object
                && !object.contains_key(&key)
            {
                object.insert(key.clone(), json!(1));
                prop_assert!(parse(&value).is_err(), "{}", value);
            }
        }
        Ok(())
    });
}

type Fixes = BTreeMap<(String, String), BTreeSet<String>>;

fn fixes_of(file: &ReleaseFile, channel: Channel) -> Fixes {
    let entries = file.entries.iter().filter(|e| e.channel == channel);
    entries
        .map(|e| {
            let ids = e.ids.iter().cloned().collect();
            ((e.source.clone(), e.version.clone()), ids)
        })
        .collect()
}

#[test]
fn debian_every_fix_has_its_entry() {
    let state = (
        "[a-c]{1,2}",
        1..5_u32,
        select(&["trixie", "bookworm", "sid"][..]),
        1..9_u32,
        select(&["low", "unimportant", "open", "never", "medium**"][..]),
    );
    check(CASES, vec(state, 1..RECORDS), |states| {
        let mut feed = json!({"base": {"CVE-1-1": {"releases": {
            "trixie": {"status": "resolved", "fixed_version": "1-1", "urgency": "low"},
            "bookworm": {"status": "open"},
        }}}});
        let mut want = Fixes::new();
        want.insert(("base".into(), "1-1".into()), ["CVE-1-1".into()].into());
        // Of two states at one place, the later one replaces the first.
        let places: BTreeMap<_, _> = states
            .into_iter()
            .map(|(source, id, release, n, kind)| ((source, id, release), (n, kind)))
            .collect();
        for ((source, id, release), (n, kind)) in places {
            let id = format!("CVE-2026-{id}");
            let version = format!("{n}-1");
            feed[&source][&id]["releases"][release] = match kind {
                "open" => json!({"status": "open", "urgency": "low"}),
                "never" => json!({"status": "resolved", "fixed_version": "0"}),
                _ => json!({"status": "resolved", "fixed_version": version, "urgency": kind}),
            };
            if release == "trixie" && !matches!(kind, "open" | "never" | "unimportant") {
                want.entry((source, version)).or_default().insert(id);
            }
        }
        let text = feed.to_string();
        let files = read("debian::convert", &text, || {
            debian::convert(text.as_bytes(), &releases(&["debian-13"]))
        });
        let Ok([Converted { file: Ok(file), .. }]) = files.as_deref() else {
            return Err(TestCaseError::fail(format!("{files:?} {text}")));
        };
        prop_assert_eq!(fixes_of(file, Channel::Free), want, "{}", text);
        Ok(())
    });
}

#[test]
fn ubuntu_every_fix_has_its_entry() {
    let affected = ("own-[a-c]", 1..9_u32, any::<bool>());
    let record = (any::<bool>(), 1..99_u32, vec(affected, 1..4));
    let excerpt = records();
    check(CASES, vec(record, 1..4), |built| {
        let mut records = excerpt.clone();
        let (mut free, mut pro) = (BTreeSet::new(), BTreeSet::new());
        for (i, (notice, n, affected)) in built.into_iter().enumerate() {
            let id = format!("CVE-2026-{n}{i}");
            let mut items = Vec::new();
            for (source, n, is_pro) in affected {
                let (ecosystem, version, fixes) = if is_pro {
                    ("Ubuntu:Pro:24.04:LTS", format!("{n}-1+esm1"), &mut pro)
                } else {
                    ("Ubuntu:24.04:LTS", format!("{n}-1"), &mut free)
                };
                items.push(json!({
                    "package": {"ecosystem": ecosystem, "name": source},
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": version}],
                    }],
                }));
                fixes.insert((source, version));
            }
            let folder = if notice { "usn" } else { "cve/2026" };
            let record = json!({"id": format!("USN-{i}-1"), "upstream": [id], "affected": items});
            records.push((format!("osv/{folder}/USN-{i}-1.json"), record.to_string()));
        }
        let feed = archive(&records);
        let input = format!("{:?}", &records[excerpt.len()..]);
        let files = read("ubuntu::convert", &input, || {
            ubuntu::convert(&feed[..], &releases(&["ubuntu-24.04"]))
        });
        let Ok([Converted { file: Ok(file), .. }]) = files.as_deref() else {
            return Err(TestCaseError::fail(format!("{files:?} {input}")));
        };
        for (channel, want) in [(Channel::Free, free), (Channel::UbuntuPro, pro)] {
            let got = fixes_of(file, channel);
            for key in &want {
                prop_assert!(got.contains_key(key), "{:?} {}", key, input);
            }
        }
        Ok(())
    });
}

#[test]
fn a_cut_feed_is_an_error() {
    let ubuntu_feed = archive(&records());
    let end = FEED.trim_end().len();
    let strategy = (0..end, 0..ubuntu_feed.len());
    check(CASES, strategy, |(json, xz)| {
        let input = format!("the first {json} bytes");
        let cut = &FEED.as_bytes()[..json];
        let files = read("debian::convert", &input, || {
            debian::convert(cut, &releases(&["debian-13"]))
        });
        prop_assert!(files.is_err(), "{}", input);
        let input = format!("the first {xz} bytes");
        let files = read("ubuntu::convert", &input, || {
            ubuntu::convert(&ubuntu_feed[..xz], &releases(&["ubuntu-24.04"]))
        });
        prop_assert!(files.is_err(), "{}", input);
        Ok(())
    });
}

#[test]
fn a_changed_byte_of_the_archive_is_an_error() {
    let feed = archive(&records());
    check(CASES, (0..feed.len(), 1..=255_u8), |(at, bits)| {
        let mut changed = feed.clone();
        changed[at] ^= bits;
        let input = format!("byte {at} xor {bits}");
        let files = read("ubuntu::convert", &input, || {
            ubuntu::convert(&changed[..], &releases(&["ubuntu-24.04"]))
        });
        prop_assert!(files.is_err(), "{}", input);
        Ok(())
    });
}

#[test]
fn a_signed_kernel_has_the_name_of_its_source() {
    let line = "(-[a-z0-9.]{1,8}){0,2}";
    let strategy = (
        0..RELEASES.len(),
        line,
        select(&["-amd64", "-arm64", "-i386"][..]),
    );
    check(CASES, strategy, |(release, line, architecture)| {
        let release = &RELEASES[release];
        let end = if release.id.starts_with("debian") {
            architecture
        } else {
            ""
        };
        let source = format!("linux-signed{line}{end}");
        let name = read("signed_kernel", &source, || signed_kernel(release, &source));
        // The data of an RPM release is by binary package, so nothing has an alias.
        let expected = (release.feed != Feed::Rpm).then(|| format!("linux{line}"));
        prop_assert_eq!(name, expected, "{} {}", release.id, source);
        let other = format!("linux{line}{end}");
        if !other.starts_with("linux-signed") {
            prop_assert_eq!(signed_kernel(release, &other), None);
        }
        Ok(())
    });
}
