//! Debian and Ubuntu: the lists of dpkg and the archives of apt.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::{Archive, PackageFile, Packages, System};
use crate::path::CleanPath;
use crate::tree::{Files, TreeError};

const FOLDER: &str = "/var/lib/dpkg";
const STATUS: &str = "/var/lib/dpkg/status";
const DIVERSIONS: &str = "/var/lib/dpkg/diversions";

pub(super) struct Debian;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArchive {
    url: String,
    suite: String,
    components: Vec<String>,
    key: String,
}

impl System for Debian {
    fn state(&self, files: &Files) -> Result<Vec<u8>, TreeError> {
        if !files.names(&format!("{FOLDER}/updates"))?.is_empty() {
            return Err(TreeError::new(FOLDER, "dpkg is working, try again later"));
        }
        files.read(STATUS)
    }

    fn packages(&self, state: &[u8], files: &Files) -> Result<Packages, TreeError> {
        let installed = parse_status(state).map_err(|why| TreeError::new(STATUS, why))?;
        let diversions = parse_diversions(&files.read(DIVERSIONS)?)
            .map_err(|why| TreeError::new(DIVERSIONS, why))?;
        let info = format!("{FOLDER}/info");
        let names: HashSet<String> = files
            .names(&info)?
            .into_iter()
            .filter_map(|name| name.into_string().ok())
            .collect();
        let mut packages = Packages::new();
        for package in installed {
            let with = format!("{}:{}", package.name, package.architecture);
            let stem = match [with.as_str(), package.name.as_str()]
                .map(|stem| names.contains(&format!("{stem}.list")))
            {
                [true, false] => with,
                [false, true] => package.name.clone(),
                _ => return Err(TreeError::new(&info, "a package has no list, or two")),
            };
            let list = format!("{info}/{stem}.list");
            let paths =
                parse_list(&files.read(&list)?).map_err(|why| TreeError::new(&list, why))?;
            let sums = format!("{stem}.md5sums");
            let mut recorded = if names.contains(&sums) {
                parse_sums(&files.read(&format!("{info}/{sums}"))?)
            } else {
                HashMap::new()
            };
            for (literal, path) in paths {
                let conffile = package.conffiles.iter().find(|c| c.path == path);
                if conffile.is_some_and(|c| c.dropped) {
                    continue;
                }
                let mut known = recorded.remove(&path).unwrap_or_default();
                known.extend(conffile.and_then(|c| c.recorded));
                let place = match diversions.get(&literal) {
                    Some((to, by)) if by.as_deref() != Some(package.name.as_str()) => to.clone(),
                    _ => path,
                };
                let file: &mut PackageFile = packages.entry(place).or_default();
                file.recorded.extend(known);
                file.conffile |= conffile.is_some();
            }
        }
        Ok(packages)
    }

    fn archive(&self, raw: toml::Table) -> Result<Archive, &'static str> {
        let raw: RawArchive = raw
            .try_into()
            .map_err(|_| "an archive has url, suite, components and key, and no other key")?;
        let RawArchive {
            url,
            suite,
            components,
            key,
        } = raw;
        if !valid_url(&url) {
            return Err("the url of an archive is https, with no login, query or fragment");
        }
        let word = |text: &str| {
            let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._/+~-".contains(&b);
            !text.is_empty() && text.bytes().all(allowed)
        };
        if !word(&suite) || components.is_empty() || !components.iter().all(|c| word(c)) {
            return Err("an archive needs a suite and components, each one word");
        }
        if !matches!(key.len(), 40 | 64) || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the key of an archive is a full fingerprint of 40 or 64 hex digits");
        }
        Ok(Archive::Debian {
            url,
            suite,
            components,
            key: key.to_ascii_uppercase(),
        })
    }
}

fn valid_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._/:+~%-".contains(&b);
    host.starts_with(|c: char| c.is_ascii_alphanumeric()) && rest.bytes().all(allowed)
}

/// A package that counts as installed.
struct Installed {
    name: String,
    architecture: String,
    conffiles: Vec<Conffile>,
}

struct Conffile {
    path: CleanPath,
    recorded: Option<[u8; 16]>,
    /// The package no longer has the file: `obsolete` or `remove-on-upgrade`.
    dropped: bool,
}

/// The lines of a file that ends with a line feed.
fn whole_lines(bytes: &[u8]) -> Result<impl Iterator<Item = &[u8]>, &'static str> {
    let whole = bytes
        .strip_suffix(b"\n")
        .ok_or("the file is empty or cut off")?;
    Ok(whole.split(|&byte| byte == b'\n'))
}

fn text(bytes: &[u8]) -> Result<&str, &'static str> {
    std::str::from_utf8(bytes).map_err(|_| "a line is no UTF-8 text")
}

fn path(bytes: &[u8]) -> Result<CleanPath, &'static str> {
    CleanPath::parse(text(bytes)?).ok_or("a line is no clean path")
}

fn parse_status(bytes: &[u8]) -> Result<Vec<Installed>, &'static str> {
    let lines: Vec<&[u8]> = whole_lines(bytes)?.collect();
    let mut installed = Vec::new();
    let mut seen = HashSet::new();
    for paragraph in lines.split(|line| line.is_empty()) {
        if paragraph.is_empty() {
            continue;
        }
        let (counts, package) = parse_package(paragraph)?;
        if !seen.insert((package.name.clone(), package.architecture.clone())) {
            return Err("a package stands twice");
        }
        if counts {
            installed.push(package);
        }
    }
    if seen.is_empty() {
        return Err("the file names no package");
    }
    Ok(installed)
}

/// One paragraph of the status file, and whether its package counts as installed.
fn parse_package(paragraph: &[&[u8]]) -> Result<(bool, Installed), &'static str> {
    // Field names are in lower case, because dpkg does not tell the cases apart.
    let mut fields: HashMap<String, Vec<&[u8]>> = HashMap::new();
    let mut last: Option<String> = None;
    for line in paragraph {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            let field = last.as_ref().and_then(|name| fields.get_mut(name));
            field.ok_or("a line belongs to no field")?.push(line);
            continue;
        }
        let colon = line.iter().position(|&byte| byte == b':');
        let (name, value) = line.split_at(colon.ok_or("a line is no field")?);
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err("a line is no field");
        }
        let name = text(name)?.to_ascii_lowercase();
        if fields.insert(name.clone(), vec![&value[1..]]).is_some() {
            return Err("a field stands twice");
        }
        last = Some(name);
    }
    let value = |name: &str| match fields.get(name).map(Vec::as_slice) {
        Some([one]) => text(one).map(|value| Some(value.trim())),
        Some(_) => Err("a field has too many lines"),
        None => Ok(None),
    };
    let word = |value: &str| {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"+.-".contains(&b);
        !value.is_empty() && !value.starts_with('.') && value.bytes().all(allowed)
    };
    let name = value("package")?.filter(|name| word(name));
    let name = name.ok_or("a package has no name")?.to_string();
    let status = value("status")?.ok_or("a package has no state")?;
    let counts = counts_as_installed(status).ok_or("a package has an unknown state")?;
    let architecture = value("architecture")?.unwrap_or("").to_string();
    if counts && !word(&architecture) {
        return Err("a package has no architecture");
    }
    let mut conffiles = Vec::new();
    if let Some((first, lines)) = fields.get("conffiles").and_then(|all| all.split_first()) {
        if !first.trim_ascii().is_empty() {
            return Err("a conffile has another form");
        }
        for line in lines {
            conffiles.push(parse_conffile(text(line)?)?);
        }
    }
    let package = Installed {
        name,
        architecture,
        conffiles,
    };
    Ok((counts, package))
}

/// Whether the three words of a state mean that the files of the package are there. `None` for a
/// word that dpkg does not know.
fn counts_as_installed(status: &str) -> Option<bool> {
    let words: Vec<&str> = status.split(' ').collect();
    let [want, flag, state] = words[..] else {
        return None;
    };
    let want = ["unknown", "install", "hold", "deinstall", "purge"].contains(&want);
    let flag = ["ok", "reinstreq"].contains(&flag);
    if !want || !flag {
        return None;
    }
    match state {
        "installed" | "triggers-awaited" | "triggers-pending" => Some(true),
        "not-installed" | "config-files" | "half-installed" | "unpacked" | "half-configured" => {
            Some(false)
        }
        _ => None,
    }
}

/// A line such as ` /etc/a.conf 0123... obsolete`, read from its end, because a path can hold a
/// space.
fn parse_conffile(line: &str) -> Result<Conffile, &'static str> {
    const FORM: &str = "a conffile has another form";
    let mut rest = line.strip_prefix(' ').ok_or(FORM)?;
    let mut dropped = false;
    loop {
        let (before, word) = rest.rsplit_once(' ').ok_or(FORM)?;
        if matches!(word, "obsolete" | "remove-on-upgrade") {
            dropped = true;
            rest = before;
            continue;
        }
        let recorded = match word {
            "newconffile" => None,
            sum => Some(parse_sum(sum).ok_or(FORM)?),
        };
        return Ok(Conffile {
            path: CleanPath::parse(before).ok_or(FORM)?,
            recorded,
            dropped,
        });
    }
}

fn parse_sum(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut sum = [0; 16];
    for (at, byte) in sum.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok()?;
    }
    Some(sum)
}

/// The files of a package, each as dpkg writes it and as a clean path. The first line of dpkg is
/// `/.`, the root.
fn parse_list(bytes: &[u8]) -> Result<Vec<(String, CleanPath)>, &'static str> {
    whole_lines(bytes)?
        .map(|line| {
            let clean = path(if line == b"/." { b"/" } else { line })?;
            Ok((text(line)?.to_string(), clean))
        })
        .collect()
}

/// The recorded checksums. A line of another form records nothing for its file.
fn parse_sums(bytes: &[u8]) -> HashMap<CleanPath, Vec<[u8; 16]>> {
    let mut sums: HashMap<CleanPath, Vec<[u8; 16]>> = HashMap::new();
    for line in bytes.split(|&byte| byte == b'\n') {
        let entry = text(line).ok().and_then(|line| {
            let (sum, path) = line.split_once("  ")?;
            Some((parse_sum(sum)?, CleanPath::parse(&format!("/{path}"))?))
        });
        if let Some((sum, path)) = entry {
            sums.entry(path).or_default().push(sum);
        }
    }
    sums
}

/// Where the file of a path went, and the package whose file took its place. `None` as the package
/// is a diversion that a person made. The key is the path as dpkg writes it, because a package can
/// divert `/lib/a` and `/usr/lib/a` to two places.
type Diversions = HashMap<String, (CleanPath, Option<String>)>;

fn parse_diversions(bytes: &[u8]) -> Result<Diversions, &'static str> {
    let mut diversions = Diversions::new();
    if bytes.is_empty() {
        return Ok(diversions);
    }
    let lines: Vec<&[u8]> = whole_lines(bytes)?.collect();
    for entry in lines.chunks(3) {
        let [from, to, by] = entry else {
            return Err("an entry has no three lines");
        };
        let by = match text(by)? {
            "" => return Err("an entry names no package"),
            ":" => None,
            package => Some(package.to_string()),
        };
        path(from)?;
        let from = text(from)?.to_string();
        if diversions.insert(from, (path(to)?, by)).is_some() {
            return Err("a path is diverted twice");
        }
    }
    Ok(diversions)
}
