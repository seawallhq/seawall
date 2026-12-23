//! Writes folders of security data in the form that `seawall-fetch` writes, with small made-up
//! data: one entry for each release, whose version tells two files apart.

// Each test program uses a part of the module.
#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const DEBIAN: &str = "debian-13";
pub const UBUNTU: &str = "ubuntu-24.04";
/// The names of three generations, the oldest first.
pub const FIRST: &str = "20261201T000000Z";
pub const SECOND: &str = "20261202T000000Z";
pub const THIRD: &str = "20261203T000000Z";
/// The data time of the generations, and a newer one.
pub const TIME: &str = "2026-12-01T00:00:00Z";
pub const LATER: &str = "2026-12-02T00:00:00Z";

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A release file whose one fix has this version.
pub fn release_file(id: &str, version: &str) -> Vec<u8> {
    json!({
        "form_version": 1,
        "release": id,
        "entries": [{
            "source": "openssl",
            "version": version,
            "channel": "free",
            "ids": ["CVE-2026-0001"],
        }],
    })
    .to_string()
    .into_bytes()
}

/// The part of `meta.json` for a file with one entry.
pub fn release_meta(bytes: &[u8], data_time: &str) -> Value {
    json!({
        "url": "https://feed.invalid/data",
        "fetch_time": data_time,
        "feed_time": null,
        "data_time": data_time,
        "download_sha256": sha256(b"download"),
        "file_sha256": sha256(bytes),
        "entries": 1,
    })
}

/// The `meta.json` of a generation with these files.
pub fn meta(name: &str, data_time: &str, files: &[(&str, Vec<u8>)]) -> Value {
    let mut meta = json!({ "form_version": 1, "generation": name, "releases": {} });
    for (id, bytes) in files {
        meta["releases"][*id] = release_meta(bytes, data_time);
    }
    meta
}

/// The folder of a generation.
pub fn generation(feed: &Path, name: &str) -> PathBuf {
    feed.join("generations").join(name)
}

/// Writes a generation with this `meta.json`, replaces one with the same name, and makes it
/// current. It returns its folder.
pub fn write_generation(
    feed: &Path,
    name: &str,
    meta: &Value,
    files: &[(&str, Vec<u8>)],
) -> PathBuf {
    let folder = generation(feed, name);
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    for (id, bytes) in files {
        fs::write(folder.join(format!("{id}.json")), bytes).unwrap();
    }
    fs::write(folder.join("meta.json"), meta.to_string()).unwrap();
    link_current(feed, &format!("generations/{name}"));
    folder
}

/// Writes a good generation of these release versions and makes it current.
pub fn good_generation(
    feed: &Path,
    name: &str,
    data_time: &str,
    versions: &[(&str, &str)],
) -> PathBuf {
    let files: Vec<(&str, Vec<u8>)> = versions
        .iter()
        .map(|(id, version)| (*id, release_file(id, version)))
        .collect();
    write_generation(feed, name, &meta(name, data_time, &files), &files)
}

/// Points the link `current` at `target`.
pub fn link_current(feed: &Path, target: &str) {
    let current = feed.join("current");
    let _ = fs::remove_file(&current);
    symlink(target, &current).unwrap();
}
