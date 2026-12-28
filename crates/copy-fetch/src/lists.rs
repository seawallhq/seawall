//! The readers of what an archive sends: the signed list of a suite, the lists of packages that it
//! names, and the answers of the Debian archive about one package.
//!
//! A value goes into an address or a path only after its check here.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};

use lzma_rust2::XzReader;
use protocol::debver::valid_debian_version;
use serde_json::Value;

use crate::request::{Arch, Archive, Moment};

/// The memory of the unpacker, in KiB. The lists need 8 to 64 MiB.
const UNPACK_KIB: u32 = 100 * 1024;

type Read1<T> = Result<T, &'static str>;

/// The size and the SHA-256 that a signed text gives for a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub sha256: String,
    pub size: u64,
}

impl File {
    fn new(sha256: &str, size: &str) -> Option<Self> {
        let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
        (sha256.len() == 64 && sha256.bytes().all(hex)).then_some(File {
            sha256: sha256.to_owned(),
            size: decimal(size)?,
        })
    }
}

fn decimal(word: &str) -> Option<u64> {
    let digits = !word.is_empty() && word.bytes().all(|c| c.is_ascii_digit());
    digits.then(|| word.parse().ok())?
}

/// The signed list of a suite, `InRelease`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub suite: Option<String>,
    pub codename: Option<String>,
    /// The files of its `SHA256` field by their path.
    pub files: BTreeMap<String, File>,
}

impl Release {
    /// Reads the signed text.
    pub fn parse(text: &str) -> Read1<Self> {
        const FORM: &str = "a signed list has another form";
        let mut fields = BTreeMap::new();
        let mut files = BTreeMap::new();
        let mut current = "";
        for line in text.split('\n') {
            if let Some(line) = line.strip_prefix(' ') {
                if current != "SHA256" {
                    continue;
                }
                let words: Vec<&str> = line.split_ascii_whitespace().collect();
                let [sha256, size, path] = words[..] else {
                    return Err(FORM);
                };
                let file = File::new(sha256, size).ok_or(FORM)?;
                if files.insert(path.to_owned(), file).is_some() {
                    return Err("a signed list repeats a file");
                }
            } else if !line.is_empty() {
                let (key, value) = line.split_once(':').ok_or(FORM)?;
                current = key;
                if fields.insert(key, value.trim()).is_some() {
                    return Err("a signed list repeats a field");
                }
            }
        }
        let field = |key: &str| fields.get(key).map(|value| (*value).to_owned());
        Ok(Release {
            suite: field("Suite"),
            codename: field("Codename"),
            files,
        })
    }
}

/// A package of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub version: String,
    pub arch: String,
    /// The path below the address of the archive.
    pub path: String,
    pub file: File,
}

/// Whether the path of a package is a relative path below `pool/` with no part that leaves it.
pub fn valid_pool_path(path: &str) -> bool {
    path.starts_with("pool/")
        && path.len() <= 1000
        && path.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, b'.' | b'+' | b'~' | b'_' | b'%' | b':' | b'/' | b'-')
        })
        && path
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..") && part.len() <= 250)
}

/// The fields of one package.
#[derive(Default)]
struct Fields {
    values: [Option<String>; FIELDS.len()],
}

const FIELDS: [&str; 6] = [
    "Package",
    "Version",
    "Architecture",
    "Filename",
    "Size",
    "SHA256",
];

impl Fields {
    fn entry(self) -> Read1<Entry> {
        const VALUE: &str = "a package of a list has a field in another form";
        let [name, version, arch, path, size, sha256] = self.values;
        let (Some(name), Some(version), Some(arch)) = (name, version, arch) else {
            return Err(VALUE);
        };
        let (Some(path), Some(size), Some(sha256)) = (path, size, sha256) else {
            return Err(VALUE);
        };
        let file = File::new(&sha256, &size).ok_or(VALUE)?;
        if !valid_debian_version(&version) || !valid_pool_path(&path) {
            return Err(VALUE);
        }
        Ok(Entry {
            name,
            version,
            arch,
            path,
            file,
        })
    }
}

/// The packages of a list whose name is one of `names`. It keeps no other, because a list has up to
/// 75 MB.
pub fn packages(mut list: impl BufRead, names: &BTreeSet<&str>) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    let mut fields = Fields::default();
    let mut any = false;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = list
            .read_until(b'\n', &mut line)
            .map_err(|error| format!("a list cannot be unpacked: {error}"))?;
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        if text.is_empty() {
            if any {
                let name = fields.values[0].as_deref();
                let name = name.ok_or("a package of a list has no name")?;
                if names.contains(name) {
                    entries.push(std::mem::take(&mut fields).entry()?);
                }
                fields = Fields::default();
                any = false;
            }
            if read == 0 {
                return Ok(entries);
            }
            continue;
        }
        any = true;
        if matches!(text[0], b' ' | b'\t') {
            continue;
        }
        let colon = text.iter().position(|c| *c == b':');
        let (key, value) = text.split_at(colon.ok_or("a line of a list has another form")?);
        let Some(at) = FIELDS.iter().position(|field| field.as_bytes() == key) else {
            continue;
        };
        let value = String::from_utf8_lossy(value[1..].trim_ascii()).into_owned();
        if fields.values[at].replace(value).is_some() {
            return Err("a package of a list repeats a field".to_owned());
        }
    }
}

/// The packages of a packed list, as [`packages`] gives them. `size` is the signed size of the
/// unpacked list, and unpacking stops there.
pub fn packed_packages(
    list: impl Read,
    size: u64,
    names: &BTreeSet<&str>,
) -> Result<Vec<Entry>, String> {
    // One byte more shows a list that is too long.
    let unpacked = XzReader::new_mem_limit(list, true, UNPACK_KIB).take(size.saturating_add(1));
    let mut unpacked = BufReader::with_capacity(64 * 1024, unpacked);
    let entries = packages(&mut unpacked, names)?;
    if unpacked.into_inner().limit() != 1 {
        return Err("a list has another size than the signed one".to_owned());
    }
    Ok(entries)
}

const ANSWER: &str = "an answer about a package has another form";

fn array<'a>(value: &'a Value, key: &str) -> Read1<&'a Vec<Value>> {
    value.get(key).and_then(Value::as_array).ok_or(ANSWER)
}

/// The versions of a package that the Debian archive knows: its answer to `/mr/binary/<name>/`.
pub fn versions(answer: &[u8]) -> Read1<BTreeSet<String>> {
    let answer: Value = serde_json::from_slice(answer).map_err(|_| ANSWER)?;
    array(&answer, "result")?
        .iter()
        .map(|one| {
            let version = one.get("binary_version").and_then(Value::as_str);
            version.map(str::to_owned).ok_or(ANSWER)
        })
        .collect()
}

/// When the Debian archive first had a package for an architecture: its answer to
/// `/mr/binary/<name>/<version>/binfiles?fileinfo=1`. `None` when it names no usable time.
///
/// A package of the security archive is in a suite of the release at once, and in the main archive
/// often only at the next point release. So the time of the security archive goes first.
pub fn first_seen(answer: &[u8], arch: Arch) -> Read1<Option<Moment>> {
    let answer: Value = serde_json::from_slice(answer).map_err(|_| ANSWER)?;
    let infos = answer.get("fileinfo").ok_or(ANSWER)?;
    let mut seen: BTreeMap<Archive, Moment> = BTreeMap::new();
    for file in array(&answer, "result")? {
        if file.get("architecture").and_then(Value::as_str) != Some(arch.name()) {
            continue;
        }
        let hash = file.get("hash").and_then(Value::as_str).ok_or(ANSWER)?;
        for info in array(infos, hash)? {
            let text = |key: &str| info.get(key).and_then(Value::as_str).unwrap_or_default();
            let archives = [Archive::Debian, Archive::DebianSecurity];
            let archive = archives
                .into_iter()
                .find(|a| a.name() == text("archive_name"));
            // The archive also has others, such as the one of the ports.
            let (Some(archive), Some(moment)) = (archive, Moment::parse(text("first_seen"))) else {
                continue;
            };
            let first = seen.entry(archive).or_insert(moment);
            *first = moment.min(*first);
        }
    }
    let security = seen.get(&Archive::DebianSecurity);
    Ok(security.or(seen.get(&Archive::Debian)).copied())
}
