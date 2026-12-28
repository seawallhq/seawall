//! Tests of seawall-library advisories-fixture. They read the folder as a reader of the advisory
//! data does: through the link `current`, with the checks of crates/advisories.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::SystemTime;

use advisories::form::{Channel, Meta, ReleaseFile, valid_generation};
use advisories::index::{AdvisoryIndex, FreshIndex};
use advisories::releases;
use protocol::plan_block::{format_utc, parse_utc};
use sha2::{Digest, Sha256};

const DAY: u64 = 86_400;

/// A small machines file that the command accepts.
const SMALL: &str = r#"[image.debian]
planted_source = "libde265"
fixed_version = "1.1.3-0+deb13u1"
advisory_ids = "CVE-2026-88373 DSA-1-1"
kernel_fixed_version = "6.12.116-1"
kernel_advisory_ids = "CVE-2026-100080"
boot_kernel_old = "6.12.115-amd64"

[[machine]]
name = "debian-planted"
image = "debian"
distribution = "debian 13"
"#;

fn range_machines() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../range/machines.toml")
}

/// A fresh temporary folder, removed when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!(
            "seawall-library-fixture-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes a machines file.
    fn machines(&self, text: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path("machines.toml");
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(args: &[&OsStr]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-library"));
    command.arg("advisories-fixture").args(args);
    command
}

fn run(machines: &Path, out: &Path, more: &[&str]) -> Output {
    let mut args = vec![
        OsStr::new("--machines"),
        machines.as_os_str(),
        OsStr::new("--out"),
        out.as_os_str(),
    ];
    args.extend(more.iter().map(OsStr::new));
    command(&args).output().unwrap()
}

/// Runs the command, which must end well and print nothing.
fn written(machines: &Path, out: &Path, more: &[&str]) {
    let output = run(machines, out, more);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(output.stdout.is_empty() && stderr.is_empty(), "{stderr}");
}

/// The one line on standard error of a run that failed with this exit code.
fn refused(output: &Output, code: i32, what: &str) -> String {
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert_eq!(output.status.code(), Some(code), "{what}: {stderr}");
    assert!(output.stdout.is_empty(), "{what}");
    assert_eq!(stderr.lines().count(), 1, "{what}: {stderr}");
    assert!(stderr.ends_with('\n'), "{what}: {stderr}");
    if code == 1 {
        let reason = stderr.trim_end().strip_prefix("seawall-library: ");
        let reason = reason.unwrap_or_else(|| panic!("{what}: {stderr}"));
        assert!(reason.len() <= 200, "{what}: {stderr}");
    }
    stderr
}

/// Every path of a tree, with what it is: a folder, the bytes of a file or the target of a link.
fn tree(root: &Path) -> BTreeMap<PathBuf, (&'static str, Vec<u8>)> {
    let mut found = BTreeMap::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(path) = open.pop() {
        let kind = fs::symlink_metadata(&path).unwrap().file_type();
        let what = if kind.is_symlink() {
            let target = fs::read_link(&path).unwrap();
            ("link", target.as_os_str().as_bytes().to_vec())
        } else if kind.is_dir() {
            open.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            ("folder", Vec::new())
        } else {
            ("file", fs::read(&path).unwrap())
        };
        found.insert(path, what);
    }
    found
}

/// The metadata and the bytes of each release file, after the checks that a reader makes before it
/// parses a release file. The folder must hold nothing else.
fn read(out: &Path) -> (Meta, BTreeMap<String, Vec<u8>>) {
    let target = fs::read_link(out.join("current")).unwrap();
    let name = target.to_str().unwrap().strip_prefix("generations/");
    let name = name.unwrap().to_string();
    assert!(valid_generation(&name), "{name}");
    let folder = out.join(&target);
    let meta = Meta::parse(&fs::read(folder.join("meta.json")).unwrap()).unwrap();
    assert_eq!(meta.generation, name);
    let mut paths = vec![
        out.to_path_buf(),
        out.join("current"),
        out.join("generations"),
        folder.clone(),
        folder.join("meta.json"),
    ];
    let mut files = BTreeMap::new();
    for (id, release) in &meta.releases {
        let path = folder.join(format!("{id}.json"));
        let bytes = fs::read(&path).unwrap();
        let sum: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(sum, release.file_sha256, "{id}");
        paths.push(path);
        files.insert(id.clone(), bytes);
    }
    paths.sort();
    assert_eq!(tree(out).into_keys().collect::<Vec<_>>(), paths);
    (meta, files)
}

/// The index of each release, by release id.
fn indexes(out: &Path) -> BTreeMap<String, AdvisoryIndex> {
    let (meta, files) = read(out);
    files
        .into_iter()
        .map(|(id, bytes)| {
            let file = ReleaseFile::parse(&bytes).unwrap();
            assert_eq!(file.release, id);
            (id, AdvisoryIndex::build(file, &meta).unwrap())
        })
        .collect()
}

fn fresh(index: &AdvisoryIndex) -> FreshIndex<'_> {
    index.fresh(index.data_time(), 7).unwrap()
}

/// The version and the ids of each free fix above the installed version. There is no other fix.
fn fixes(index: &AdvisoryIndex, source: &str, installed: &str) -> Vec<(String, String)> {
    let fixes = fresh(index).fixes_above(source, installed).unwrap();
    assert!(fixes.subscription.is_empty());
    fixes
        .free
        .iter()
        .inspect(|e| assert_eq!(e.channel, Channel::Free))
        .map(|e| (e.version.clone(), e.ids.join(" ")))
        .collect()
}

/// Each image of range/machines.toml with its release id.
fn images() -> Vec<(String, &'static str, toml::Table)> {
    let text = fs::read_to_string(range_machines()).unwrap();
    let table: toml::Table = toml::from_str(&text).unwrap();
    let machines = table["machine"].as_array().unwrap();
    table["image"]
        .as_table()
        .unwrap()
        .iter()
        .map(|(name, image)| {
            let machine = machines
                .iter()
                .find(|m| m["image"].as_str() == Some(name))
                .unwrap();
            let distribution = machine["distribution"].as_str().unwrap();
            let release = releases::by_os_release(distribution).unwrap();
            (name.clone(), release.id, image.as_table().unwrap().clone())
        })
        .collect()
}

fn text<'a>(image: &'a toml::Table, key: &str) -> &'a str {
    image[key].as_str().unwrap()
}

#[test]
fn the_reader_accepts_the_data_of_the_range() {
    let dir = Temp::new("range");
    let out = dir.path("feed");
    written(&range_machines(), &out, &[]);
    let indexes = indexes(&out);
    let ids: Vec<&str> = indexes.keys().map(String::as_str).collect();
    assert_eq!(
        ids,
        ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"]
    );
    for (name, id, image) in images() {
        let source = text(&image, "planted_source");
        let fixed = text(&image, "fixed_version");
        assert_eq!(
            fixes(&indexes[id], source, text(&image, "planted_version")),
            [(fixed.to_string(), text(&image, "advisory_ids").to_string())],
            "{name}"
        );
        assert_eq!(fixes(&indexes[id], source, fixed), [], "{name}");
    }
}

#[test]
fn the_kernel_pins_fit_the_images() {
    // By image: the source of its kernel package, the package version of boot_kernel_old and the
    // version of the kernel package in the image. They move with the pins of the image.
    let kernels = BTreeMap::from([
        ("debian", ("linux-signed-amd64", "6.12.115-2", "6.12.121-1")),
        ("debian12", ("linux-signed-amd64", "6.1.192-2", "6.1.195-1")),
        ("ubuntu", ("linux-signed", "6.8.0-137.137", "6.8.0-155.155")),
        (
            "ubuntu2204",
            ("linux-signed", "5.15.0-190.200", "5.15.0-208.218"),
        ),
    ]);
    let dir = Temp::new("kernels");
    let out = dir.path("feed");
    written(&range_machines(), &out, &[]);
    let indexes = indexes(&out);
    let images = images();
    assert_eq!(images.len(), kernels.len());
    for (name, id, image) in images {
        let (source, old, current) = kernels[name.as_str()];
        let fix = (
            text(&image, "kernel_fixed_version").to_string(),
            text(&image, "kernel_advisory_ids").to_string(),
        );
        assert_eq!(fixes(&indexes[id], source, old), [fix], "{name}");
        assert_eq!(fixes(&indexes[id], source, current), [], "{name}");
    }
}

#[test]
fn the_data_time_is_the_time_of_the_run_or_the_given_one() {
    let dir = Temp::new("times");
    let machines = dir.machines(SMALL);
    let now = || {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        since.unwrap().as_secs()
    };
    let before = now();
    written(&machines, &dir.path("now"), &[]);
    let after = now();
    let (meta, _) = read(&dir.path("now"));
    let release = &meta.releases["debian-13"];
    let time = parse_utc(&release.data_time).unwrap();
    assert!((before..=after).contains(&time), "{}", release.data_time);
    assert_eq!(release.fetch_time, release.data_time);
    assert_eq!(meta.generation, release.data_time.replace(['-', ':'], ""));

    let now = parse_utc("2026-12-23T12:00:00Z").unwrap();
    let old = format_utc(now - 8 * DAY).unwrap();
    written(&machines, &dir.path("old"), &["--data-time", &old]);
    let (meta, _) = read(&dir.path("old"));
    let release = &meta.releases["debian-13"];
    assert_eq!(release.fetch_time, old);
    assert_eq!(release.data_time, old);
    assert_eq!(release.feed_time, None);
    let index = &indexes(&dir.path("old"))["debian-13"];
    let error = index.fresh(now, 7).unwrap_err();
    assert_eq!(error.reason(), "advisory_data_stale");
    assert!(index.fresh(now, 8).is_ok());
}

#[test]
fn empty_data_is_a_generation_without_entries() {
    let dir = Temp::new("empty");
    let time = "2026-12-01T00:00:00Z";
    for (name, more) in [
        ("now", &["--empty"][..]),
        ("dated", &["--empty", "--data-time", time]),
    ] {
        let out = dir.path(name);
        written(&range_machines(), &out, more);
        let (meta, files) = read(&out);
        assert_eq!(files.len(), 4, "{name}");
        for (id, bytes) in &files {
            assert_eq!(meta.releases[id].entries, 0, "{name}: {id}");
            assert_eq!(
                meta.releases[id].data_time == time,
                name == "dated",
                "{name}: {id}"
            );
            let error = ReleaseFile::parse(bytes).unwrap_err();
            assert_eq!(error.reason(), "no_advisory_data", "{name}: {id}");
        }
    }
}

#[test]
fn the_same_input_gives_the_same_release_files() {
    let dir = Temp::new("same");
    written(&range_machines(), &dir.path("a"), &[]);
    written(&range_machines(), &dir.path("b"), &[]);
    assert_eq!(read(&dir.path("a")).1, read(&dir.path("b")).1);
}

#[test]
fn wrong_arguments_give_the_usage() {
    let dir = Temp::new("usage");
    let machines = dir.machines(SMALL).into_os_string();
    let out = dir.path("feed").into_os_string();
    let not_utf8 = OsStr::from_bytes(b"feed-\xff").to_os_string();
    let words = |words: &[&str]| -> Vec<OsString> {
        words
            .iter()
            .map(|word| match *word {
                "MACHINES" => machines.clone(),
                "OUT" => out.clone(),
                "NOT-UTF-8" => not_utf8.clone(),
                word => word.into(),
            })
            .collect()
    };
    let time = "2026-12-01T00:00:00Z";
    let good = ["--machines", "MACHINES", "--out", "OUT"];
    let mut cases = vec![
        words(&[]),
        words(&["--machines", "MACHINES"]),
        words(&["--out", "OUT"]),
        words(&["--machines", "--out", "OUT"]),
        words(&["--machines", "MACHINES", "--out"]),
        words(&["--machines", "MACHINES", "--out", "--empty"]),
        words(&["--machines", "MACHINES", "--out", "NOT-UTF-8"]),
    ];
    for more in [
        &["--machines", "MACHINES"][..],
        &["--out", "OUT"],
        &["--data-time", time, "--data-time", time],
        &["--empty", "--empty"],
        &["--data-time"],
        &["--data-time", "--empty"],
        &["--other"],
        &["other"],
        &["NOT-UTF-8"],
    ] {
        cases.push(words(&[&good[..], more].concat()));
    }
    for case in cases {
        let args: Vec<&OsStr> = case.iter().map(OsString::as_os_str).collect();
        let output = command(&args).current_dir(&dir.0).output().unwrap();
        let line = refused(&output, 2, &format!("{case:?}"));
        for name in [
            "usage: ",
            "seawall-library plants ",
            "seawall-library advisories-fixture ",
        ] {
            assert!(line.contains(name), "{case:?}: {line}");
        }
        assert_eq!(tree(&dir.0).len(), 2, "{case:?}: a file was made");
    }
}

#[test]
fn the_options_can_come_in_any_order() {
    let dir = Temp::new("order");
    let machines = dir.machines(SMALL);
    let out = dir.path("feed");
    let args = [
        OsStr::new("--empty"),
        OsStr::new("--out"),
        out.as_os_str(),
        OsStr::new("--data-time"),
        OsStr::new("2026-12-01T00:00:00Z"),
        OsStr::new("--machines"),
        machines.as_os_str(),
    ];
    let output = command(&args).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(read(&out).0.releases["debian-13"].entries, 0);
}

#[test]
fn refused_machines_files() {
    let dir = Temp::new("refused");
    let out = dir.path("feed");
    let check = |machines: &Path, more: &[&str], what: &str, parts: &[&str]| {
        let line = refused(&run(machines, &out, more), 1, what);
        for part in parts {
            assert!(line.contains(part), "{what}: no {part:?} in {line}");
        }
        assert!(fs::symlink_metadata(&out).is_err(), "{what}");
    };

    let mut cases: Vec<(String, String, Vec<&str>)> = Vec::new();
    // Each pin missing, empty and a number.
    for key in [
        "planted_source",
        "fixed_version",
        "advisory_ids",
        "kernel_fixed_version",
        "kernel_advisory_ids",
        "boot_kernel_old",
    ] {
        for new in ["", "KEY = \"\"\n", "KEY = 7\n"] {
            let new = new.replace("KEY", key);
            let text: String = SMALL
                .split_inclusive('\n')
                .map(|line| match line.starts_with(&format!("{key} = ")) {
                    true => new.as_str(),
                    false => line,
                })
                .collect();
            assert_ne!(text, SMALL);
            cases.push((
                format!("{key} as {new:?}"),
                text,
                vec!["machines file: [image.debian]: ", key],
            ));
        }
    }
    // The text to replace, the new text, and what the reason names.
    let image = SMALL.split("[[machine]]").next().unwrap();
    let second = format!("{}\n[[machine]]\n", image.replace("debian]", "other]"));
    let bad_kernel = ["[image.debian]: ", "kernel_fixed_version: bad version"];
    for (old, new, parts) in [
        (
            "CVE-2026-88373 DSA-1-1",
            "CVE-2026-88373 dsa-1",
            &["[image.debian]: ", "advisory_ids: bad advisory id", "dsa-1"][..],
        ),
        (
            "CVE-2026-88373 DSA-1-1",
            "CVE-2026-88373  DSA-1-1",
            &["[image.debian]: ", "advisory_ids: bad advisory id"],
        ),
        (
            "\"CVE-2026-100080\"",
            "\"100080\"",
            &["[image.debian]: ", "kernel_advisory_ids: bad advisory id"],
        ),
        (
            "1.1.3-0+deb13u1",
            "one",
            &["[image.debian]: ", "fixed_version: bad version of libde265"],
        ),
        (
            "CVE-2026-88373 DSA-1-1",
            "CVE-2026-88373 DSA-1-1 CVE-2026-88373",
            &[
                "[image.debian]: ",
                "advisory_ids: CVE-2026-88373 stands twice",
            ],
        ),
        ("6.12.116-1", "6.12.116 1", &bad_kernel),
        (
            "6.12.115-amd64",
            "6.12.115 amd64",
            &["[image.debian]: ", "boot_kernel_old: bad kernel release"],
        ),
        (
            "6.12.115-amd64",
            "linux-6.12.115",
            &["[image.debian]: ", "boot_kernel_old: bad kernel release"],
        ),
        (
            "libde265",
            "Libde265",
            &["[image.debian]: ", "planted_source: bad source name"],
        ),
        (
            "distribution = \"debian 13\"",
            "distribution = \"debian 10\"",
            &["[image.debian]: ", "debian 10"],
        ),
        (
            "distribution = \"debian 13\"",
            "distribution = \"rocky 9.9\"",
            &["[image.debian]: ", "rocky 9.9"],
        ),
        (
            "distribution = \"debian 13\"\n",
            "",
            &["[image.debian]: ", "no distribution"],
        ),
        (
            "image = \"debian\"",
            "image = \"other\"",
            &["[image.debian]: ", "no machine"],
        ),
        (
            "[[machine]]\n",
            "[[machine]]\nimage = \"debian\"\ndistribution = \"debian 12\"\n\n[[machine]]\n",
            &["[image.debian]: ", "debian 12", "debian 13"],
        ),
        (
            "[[machine]]\n",
            "[[machine]]\nimage = \"other\"\ndistribution = \"debian 13\"\n\nSECOND",
            &["[image.other]: ", "debian-13"],
        ),
        ("[image.debian]", "[other.debian]", &["no [image.<name>]"]),
        ("[image.debian]", "[image.debian", &["machines file: "]),
    ] {
        let text = SMALL.replacen(old, new, 1).replace("SECOND", &second);
        assert_ne!(text, SMALL);
        cases.push((format!("{old:?} as {new:?}"), text, parts.to_vec()));
    }
    cases.push((
        "an empty file".to_string(),
        String::new(),
        vec!["machines file: no [image.<name>]"],
    ));
    for (what, text, parts) in &cases {
        let machines = dir.machines(text);
        check(&machines, &[], what, parts);
        // Empty data has no entry, and its pins are checked all the same.
        check(&machines, &["--empty"], what, parts);
    }

    let file = ["machines file: "];
    check(&dir.machines(b"\xff"), &[], "not UTF-8", &file);
    check(&dir.path("missing.toml"), &[], "no file", &file);
    check(&dir.0, &[], "a folder", &file);

    // A long path does not push the image and the key out of the line.
    let long = dir.path(&"a".repeat(210));
    fs::create_dir(&long).unwrap();
    let machines = long.join("machines.toml");
    fs::write(&machines, SMALL.replace("6.12.116-1", "6.12.116 1")).unwrap();
    check(&machines, &[], "a long path", &bad_kernel);

    let machines = dir.machines(SMALL);
    for time in [
        "",
        "2026-12-01",
        "2026-12-01T00:00:00+00:00",
        "2026-02-30T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "9999-12-31T23:59:59Z",
    ] {
        check(&machines, &["--data-time", time], time, &["--data-time"]);
    }
    written(&machines, &out, &[]);
}

#[test]
fn an_existing_path_stays_as_it_is() {
    let dir = Temp::new("existing");
    let machines = dir.machines(SMALL);
    fs::write(dir.path("file"), "text").unwrap();
    fs::create_dir(dir.path("folder")).unwrap();
    written(&machines, &dir.path("earlier"), &[]);
    // What a killed run leaves.
    fs::create_dir_all(dir.path("killed/generations/20261223T000000Z")).unwrap();
    fs::write(
        dir.path("killed/generations/20261223T000000Z/debian-13.json"),
        "{",
    )
    .unwrap();
    symlink("nothing", dir.path("link")).unwrap();
    let before = tree(&dir.0);
    for name in [
        "file",
        "folder",
        "earlier",
        "killed",
        "link",
        "no-parent/feed",
    ] {
        let output = run(&machines, &dir.path(name), &[]);
        let line = refused(&output, 1, name);
        assert!(line.contains("the folder --out: "), "{name}: {line}");
        assert_eq!(tree(&dir.0), before, "{name}");
    }
}

#[test]
fn one_of_two_runs_at_once_writes_the_folder() {
    let dir = Temp::new("two-runs");
    let machines = dir.machines(SMALL);
    for round in 0..10 {
        let out = dir.path(&format!("feed-{round}"));
        let args = [
            OsStr::new("--machines"),
            machines.as_os_str(),
            OsStr::new("--out"),
            out.as_os_str(),
        ];
        let start = || {
            let mut command = command(&args);
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            command.spawn().unwrap()
        };
        let runs = [start(), start()].map(|child| child.wait_with_output().unwrap());
        let mut codes = runs.each_ref().map(|output| output.status.code());
        codes.sort();
        assert_eq!(codes, [Some(0), Some(1)], "round {round}");
        assert_eq!(indexes(&out).len(), 1, "round {round}");
    }
}
