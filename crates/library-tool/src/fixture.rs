//! `seawall-library advisories-fixture`: a small, fixed generation of advisory data for the range.
//!
//! The entries come from the pins of each `[image.<name>]` table of the machines file, so a result
//! on the range does not depend on the advisories of the day. The folder has the form that
//! `seawall-fetch` writes. The types and the checks are those of `advisories::form`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::SystemTime;

use advisories::form::{Channel, Entry, FORM_VERSION, Meta, ReleaseFile, ReleaseMeta, bounded};
use advisories::releases::{self, Feed, Release};
use protocol::plan_block::{format_utc, parse_utc};
use sha2::{Digest, Sha256};

/// The origin that `meta.json` states. The top-level domain `.invalid` is reserved, so no reader
/// takes the data for a feed.
const URL: &str = "https://fixture.invalid/range/machines.toml";
/// The source under which both distributions list the fixes of their signed kernels.
const KERNEL: &str = "linux";

/// The arguments of the command.
pub struct Options<'a> {
    pub machines: &'a str,
    pub out: &'a str,
    /// The time of the data. Without it, the time of the run.
    pub data_time: Option<&'a str>,
    /// Lists every release with no entry.
    pub empty: bool,
}

/// Writes the data to a new folder. An error is one bounded line, and it leaves no folder.
pub fn run(options: &Options) -> Result<(), String> {
    generate(options).map_err(bounded)
}

fn generate(options: &Options) -> Result<(), String> {
    // The path stays out of the reason: a long one would push out the image and the key.
    let refused = |why: String| format!("machines file: {why}");
    let input = fs::read(options.machines).map_err(|e| refused(e.to_string()))?;
    let text = std::str::from_utf8(&input).map_err(|e| refused(e.to_string()))?;
    let mut files = release_files(text).map_err(refused)?;
    if options.empty {
        for file in files.values_mut() {
            file.entries.clear();
        }
    }

    let (now_seconds, now) = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| {
            format_utc(since.as_secs())
                .ok()
                .map(|now| (since.as_secs(), now))
        })
        .ok_or("the clock is not between 1970 and 9999")?;
    let data_time = options.data_time.unwrap_or(&now);
    let data_seconds = parse_utc(data_time)
        .map_err(|_| format!("--data-time is not a time YYYY-MM-DDTHH:MM:SSZ: {data_time}"))?;
    // Stricter than the readers, which take data up to one hour ahead because their clock can
    // differ from that of the source. Here one clock gives both times.
    if data_seconds > now_seconds {
        return Err(format!(
            "--data-time is after the time of the run: {data_time}"
        ));
    }

    let mut meta = Meta {
        form_version: FORM_VERSION,
        generation: now.replace(['-', ':'], ""),
        releases: BTreeMap::new(),
    };
    let mut written = Vec::new();
    for (id, file) in &files {
        let bytes = serde_json::to_vec(file).map_err(|e| e.to_string())?;
        let release = ReleaseMeta {
            url: URL.to_string(),
            fetch_time: data_time.to_string(),
            feed_time: None,
            data_time: data_time.to_string(),
            download_sha256: sha256(&input),
            file_sha256: sha256(&bytes),
            entries: file.entries.len() as u32,
        };
        meta.releases.insert(id.to_string(), release);
        written.push((format!("{id}.json"), bytes));
    }
    let bytes = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
    Meta::parse(&bytes).map_err(|e| format!("meta.json: {e}"))?;
    written.push(("meta.json".to_string(), bytes));
    write(Path::new(options.out), &meta.generation, &written)
}

/// The checked file of each release, by release id, from the text of the machines file.
fn release_files(text: &str) -> Result<BTreeMap<&'static str, ReleaseFile>, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let images = table
        .get("image")
        .and_then(toml::Value::as_table)
        .filter(|images| !images.is_empty())
        .ok_or("no [image.<name>] table")?;
    let mut files = BTreeMap::new();
    for (name, image) in images {
        let refused = |why: String| format!("[image.{name}]: {why}");
        let image = image
            .as_table()
            .ok_or_else(|| refused("not a table".to_string()))?;
        let release = release_of(&table, name).map_err(refused)?;
        let file = release_file(release, image).map_err(refused)?;
        if files.insert(release.id, file).is_some() {
            return Err(refused(format!("another image has {} too", release.id)));
        }
    }
    Ok(files)
}

/// The release of an image: the one distribution of the machines that name the image.
fn release_of(table: &toml::Table, image: &str) -> Result<&'static Release, String> {
    let distributions = table
        .get("machine")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| m.get("image").and_then(toml::Value::as_str) == Some(image))
        .map(|m| m.get("distribution").and_then(toml::Value::as_str))
        .collect::<Option<BTreeSet<&str>>>()
        .ok_or("a machine of the image has no distribution")?;
    let mut distributions = distributions.into_iter();
    match (distributions.next(), distributions.next()) {
        (Some(one), None) => match releases::by_os_release(one) {
            Some(release) if release.feed == Feed::Rpm => Err(format!(
                "the fixture does not support {one}, whose data is by RPM package"
            )),
            Some(release) => Ok(release),
            None => Err(format!(
                "the advisory data does not know the distribution {one}"
            )),
        },
        (None, _) => Err("no machine has the image".to_string()),
        (Some(one), Some(other)) => Err(format!(
            "the machines have the distributions {one} and {other}"
        )),
    }
}

/// The two fixes of an image: the planted package's and the kernel's.
fn release_file(release: &Release, image: &toml::Table) -> Result<ReleaseFile, String> {
    // The data does not hold this pin, but a file without it is not complete. Its form is the one that
    // range/up.sh asks of boot_kernel.
    let kernel = pin(image, "boot_kernel_old")?;
    if !kernel.starts_with(|c: char| c.is_ascii_digit())
        || !kernel
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+~-".contains(&c))
    {
        return Err(format!("boot_kernel_old: bad kernel release {kernel}"));
    }
    let planted = entry(
        release,
        image,
        pin(image, "planted_source")?,
        "fixed_version",
        "advisory_ids",
    )?;
    let kernel = entry(
        release,
        image,
        KERNEL,
        "kernel_fixed_version",
        "kernel_advisory_ids",
    )?;
    checked(release, vec![planted, kernel])
}

/// One fix in the free archive. The rules of the form run after each pin, so that a refusal names
/// the key of the pin that breaks one.
fn entry(
    release: &Release,
    image: &toml::Table,
    source: &str,
    version_key: &str,
    ids_key: &str,
) -> Result<Entry, String> {
    let check = |key: &str, entry: &Entry| {
        checked(release, vec![entry.clone()]).map_err(|why| format!("{key}: {why}"))
    };
    // A valid version and a valid id stand in until their pins are read.
    let mut entry = Entry {
        source: source.to_string(),
        version: "0".to_string(),
        channel: Channel::Free,
        ids: vec!["CVE-0".to_string()],
    };
    check("planted_source", &entry)?;
    entry.version = pin(image, version_key)?.to_string();
    check(version_key, &entry)?;
    // Two blanks in a row give an empty id, which the form refuses.
    entry.ids = pin(image, ids_key)?
        .split(' ')
        .map(str::to_string)
        .collect();
    check(ids_key, &entry)?;
    // The form takes a repeated id, but the converters never write one.
    let mut seen = BTreeSet::new();
    if let Some(id) = entry.ids.iter().find(|id| !seen.insert(*id)) {
        return Err(format!("{ids_key}: {id} stands twice"));
    }
    Ok(entry)
}

/// The text of a pin.
fn pin<'a>(image: &'a toml::Table, key: &str) -> Result<&'a str, String> {
    let value = image.get(key).ok_or_else(|| format!("no {key}"))?;
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("{key} is not a quoted string with text in it"))
}

/// A release file of these entries that the reader of the data accepts.
fn checked(release: &Release, entries: Vec<Entry>) -> Result<ReleaseFile, String> {
    let file = ReleaseFile {
        form_version: FORM_VERSION,
        release: release.id.to_string(),
        entries,
    };
    let bytes = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
    ReleaseFile::parse(&bytes).map_err(|e| e.to_string())
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Makes the folder `out` with one generation of these files. The link `current` comes last, so a
/// reader never sees a part of the data. After an error, the folder is gone again.
fn write(out: &Path, generation: &str, files: &[(String, Vec<u8>)]) -> Result<(), String> {
    // It refuses every path that exists, so only the folder of this run is ever removed below.
    fs::create_dir(out).map_err(|e| format!("the folder --out: {e}"))?;
    let fill = || -> io::Result<()> {
        let target = Path::new("generations").join(generation);
        let folder = out.join(&target);
        fs::create_dir_all(&folder)?;
        for (name, bytes) in files {
            fs::write(folder.join(name), bytes)?;
        }
        symlink(&target, out.join("current"))
    };
    fill().map_err(|error| match fs::remove_dir_all(out) {
        Ok(()) => format!("writing the data: {error}"),
        Err(why) => format!("writing the data: {error}. The unfinished folder stays: {why}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_that_fails_midway_leaves_no_folder() {
        let out =
            std::env::temp_dir().join(format!("seawall-library-midway-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        let good = ("good.json".to_string(), b"{}".to_vec());
        let bad = ("no-folder/bad.json".to_string(), b"{}".to_vec());
        let error = write(&out, "20261223T000000Z", &[good.clone(), bad]).unwrap_err();
        assert!(error.starts_with("writing the data: "), "{error}");
        assert!(fs::symlink_metadata(&out).is_err());
        // So the same folder works for the next run.
        write(&out, "20261223T000000Z", &[good]).unwrap();
        assert_eq!(fs::read(out.join("current/good.json")).unwrap(), b"{}");
        fs::remove_dir_all(&out).unwrap();
    }
}
