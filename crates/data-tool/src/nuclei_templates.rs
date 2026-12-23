//! The command `nuclei-templates`: fills in and checks the hashes of the nuclei template set.

use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use checks::nuclei::TemplateSet;
use sha2::{Digest, Sha256};

/// The callback server of nuclei: the word of a placeholder such as `{{interactsh-url}}`, and the
/// public hosts of the server, which some templates name directly.
const CALLBACKS: [&str; 8] = [
    "interactsh",
    "interact.sh",
    "oast.fun",
    "oast.live",
    "oast.me",
    "oast.online",
    "oast.pro",
    "oast.site",
];

/// The folder of the release with the files that templates load, such as lists of payloads. The
/// set has no hash of them.
const HELPERS: &str = "helpers/";

/// The file of the release with a checksum of each other file. It differs in each release.
const CHECKSUMS: &str = "templates-checksum.txt";

/// Fills each empty `sha256` of the template set in the file `set` from the templates release
/// unpacked in the folder `release`, checks the others, and writes the set back sorted by path.
/// The error is the line to print. After an error, the file is as it was.
pub fn nuclei_templates(release: &Path, set: &Path) -> Result<(), String> {
    if !release.is_dir() {
        return Err(format!("{}: not a folder", release.display()));
    }
    let named = |error: &dyn Display| format!("{}: {error}", set.display());
    let first = fs::read(set).map_err(|e| named(&e))?;
    let text = std::str::from_utf8(&first).map_err(|e| named(&e))?;
    let mut templates = TemplateSet::parse(text).map_err(|e| named(&e))?;
    check_release(release, &templates)?;
    templates.entries.sort_by(|a, b| a.path.cmp(&b.path));
    for entry in &mut templates.entries {
        let hash = check_file(release, &entry.path, &entry.sha256)?;
        entry.sha256 = hash;
    }
    let new = templates.render();
    if new.as_bytes() == first {
        return Ok(());
    }
    // The filled hashes make the text longer, so it can now be over the limit of the form.
    TemplateSet::parse(&new).map_err(|e| named(&format_args!("after the fill: {e}")))?;
    replace(set, &first, new.as_bytes())
}

/// Refuses a folder that is not the templates release that the set pins.
fn check_release(release: &Path, set: &TemplateSet) -> Result<(), String> {
    let named = release.display();
    let other = |why: &str| {
        let pinned = &set.templates;
        Err(format!(
            "{named}: not the release {pinned}: {CHECKSUMS} {why}"
        ))
    };
    match read_regular(&release.join(CHECKSUMS)) {
        Ok(Some(bytes)) if sha256(&bytes) == set.templates_sha256 => Ok(()),
        Ok(Some(_)) => other("does not have the SHA-256 of the set"),
        Ok(None) => other("is missing"),
        Err(e) => Err(format!("{named}: {CHECKSUMS}: {e}")),
    }
}

/// The bytes of a file, or `None` when there is no regular file at this path. A link is not one.
fn read_regular(file: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(file) {
        Ok(metadata) if metadata.is_file() => fs::read(file).map(Some),
        Ok(_) => Ok(None),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The SHA-256 of a template file of the release. Refuses a file that is missing, that does not
/// have the hash `expected` when that is not empty, that names a callback server, or that names a
/// file in the folder `helpers`.
fn check_file(release: &Path, path: &str, expected: &str) -> Result<String, String> {
    let bytes = read_regular(&release.join(path))
        .map_err(|e| format!("{path}: {e}"))?
        .ok_or_else(|| format!("missing: {path}"))?;
    let hash = sha256(&bytes);
    if !expected.is_empty() && hash != expected {
        return Err(format!("sha256_changed: {path}"));
    }
    if CALLBACKS.iter().any(|callback| holds(&bytes, callback)) {
        return Err(format!("interactsh: {path}"));
    }
    if holds(&bytes, HELPERS) {
        return Err(format!("helper_file: {path}"));
    }
    Ok(hash)
}

/// Whether the bytes hold this text, in upper or lower case.
fn holds(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|window| window.eq_ignore_ascii_case(text.as_bytes()))
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Replaces the file `set`, whose bytes were `first`, with the bytes `new` in one step: it writes
/// a temporary file in the same folder and renames it. Refuses when the file no longer holds
/// `first`, so an edit during the run is not lost. After an error, no temporary file is left.
pub fn replace(set: &Path, first: &[u8], new: &[u8]) -> Result<(), String> {
    let failed = |e: io::Error| format!("{}: write: {e}", set.display());
    let mut temporary = set.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // Until the file is made, there is nothing to remove, and a file of that name is not ours.
    let mut file = File::create_new(&temporary).map_err(failed)?;
    let result = file
        .write_all(new)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::read(set))
        .map_err(failed)
        .and_then(|now| {
            if now == first {
                fs::rename(&temporary, set).map_err(failed)
            } else {
                Err(format!("{}: changed during the run", set.display()))
            }
        });
    if result.is_err() {
        // The first error is the one to report.
        let _ = fs::remove_file(&temporary);
    }
    result
}
