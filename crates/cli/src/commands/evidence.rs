//! `evidence verify`, `evidence export <dir>` and `evidence anchor <file>`: read the record
//! directly, without the gateway. `evidence verify <record>` checks a copy or an audit folder.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;

use evidence::audit::{ListPaths, verify_export};
use nix::sys::stat::{Mode, fchmod};
use serde_json::Value;

use super::init::{create_dir, parent_of, sync_dir};
use crate::output::Outcome;
use crate::record::{RETRY_DELAY, record_failure, verify_twice};

pub(crate) fn evidence_verify(record: &Path) -> Outcome {
    match verify_twice(record) {
        Ok(fp) => Outcome::success(vec![], vec!["record: whole".into()], Some(fp)),
        Err(e) => record_failure(&e),
    }
}

/// Checks a copy of a record, and with `list` (the content folder and the file list) the whole
/// audit folder around it. One pass: nobody appends to a copy.
pub(crate) fn evidence_verify_folder(
    record: &Path,
    list: Option<(&Path, &Path)>,
    anchor: Option<&Path>,
) -> Outcome {
    let paths = list.map(|(content, manifest)| ListPaths { content, manifest });
    let report = match verify_export(record, paths, anchor) {
        Ok(report) => report,
        Err(e) => {
            let mut outcome = Outcome::failure(e.reason, e.detail, e.fingerprint);
            outcome.json.insert("check".into(), Value::from(e.check));
            outcome.lines.push(format!("{}: {}", e.check, e.reason));
            return outcome;
        }
    };
    let anchor = if anchor.is_some() { "ok" } else { "not given" };
    // The word of each check, and its count of files.
    let manifest = match report.manifest_files {
        Some(_) => "ok",
        None => "not given",
    };
    let content = match (report.manifest_files, report.content_files) {
        (_, Some(_)) => "ok",
        (Some(_), None) => "not included",
        (None, None) => "not given",
    };
    let line = |check: &str, word: &str, files: Option<usize>| match files {
        Some(n) => format!("{check}: {word} {n} files"),
        None => format!("{check}: {word}"),
    };
    Outcome::success(
        vec![
            ("chain", Value::from("ok")),
            ("anchor", Value::from(anchor)),
            ("manifest", Value::from(manifest)),
            ("content", Value::from(content)),
            ("manifest_files", Value::from(report.manifest_files)),
            ("content_files", Value::from(report.content_files)),
        ],
        vec![
            format!("chain: ok {}", report.fingerprint),
            line("anchor", anchor, None),
            line("manifest", manifest, report.manifest_files),
            line("content", content, report.content_files),
        ],
        Some(report.fingerprint),
    )
}

pub(crate) fn evidence_anchor(record: &Path, file: &Path) -> Outcome {
    let fp = match verify_twice(record) {
        Ok(fp) => fp,
        Err(e) => return record_failure(&e),
    };
    match write_anchor(file, &fp) {
        Ok(()) => Outcome::success(
            vec![("anchor", Value::from(file.display().to_string()))],
            vec![format!("anchor: {}", file.display())],
            Some(fp),
        ),
        Err(e) => Outcome::failure(
            "io_error",
            format!("cannot write the anchor {}: {e}", file.display()),
            Some(fp),
        ),
    }
}

/// Writes the fingerprint and one line feed to `<file>.tmp`, syncs it, renames it over `file` and
/// syncs the parent folder, so an old anchor is replaced whole or not at all.
fn write_anchor(file: &Path, fp: &str) -> io::Result<()> {
    let mut tmp_name = OsString::from(file.as_os_str());
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    // A leftover from a run that stopped.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        fchmod(&f, Mode::from_bits_truncate(0o644))?;
        f.write_all(format!("{fp}\n").as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, file)?;
        sync_dir(parent_of(file))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(crate) fn evidence_export(record: &Path, dir: &Path) -> Outcome {
    if fs::symlink_metadata(dir).is_ok() {
        return Outcome::failure(
            "export_exists",
            format!("{} exists already", dir.display()),
            None,
        );
    }
    let mut made = Vec::new();
    if let Err(e) = create_dir(&mut made, dir, Mode::from_bits_truncate(0o700), None) {
        if !made.is_empty() {
            let _ = fs::remove_dir(dir);
        }
        return Outcome::failure(
            "io_error",
            format!("cannot create {}: {e}", dir.display()),
            None,
        );
    }
    let mut result = copy_and_verify(record, dir);
    if result.is_err() {
        // The gateway can be in the middle of an append: empty the copy and try once more.
        result = empty_dir(dir).map_err(evidence::Error::Io).and_then(|()| {
            thread::sleep(RETRY_DELAY);
            copy_and_verify(record, dir)
        });
    }
    match result {
        Ok((files, fp)) => Outcome::success(
            vec![
                ("dir", Value::from(dir.display().to_string())),
                ("files", Value::from(files)),
            ],
            vec![format!("exported {files} files to {}", dir.display())],
            Some(fp),
        ),
        Err(e) => {
            let _ = fs::remove_dir_all(dir);
            record_failure(&e)
        }
    }
}

/// Copies each record file byte for byte, syncs the copy and checks it. Returns the number of
/// files and the last fingerprint of the copy.
fn copy_and_verify(record: &Path, dir: &Path) -> Result<(usize, String), evidence::Error> {
    let files = evidence::record_files(record)?;
    for src in &files {
        let bytes = fs::read(src)?;
        let name = src.file_name().ok_or_else(|| {
            evidence::Error::Io(io::Error::other(format!(
                "no file name in {}",
                src.display()
            )))
        })?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    sync_dir(dir)?;
    let fp = evidence::verify_chain(dir)?;
    Ok((files.len(), fp))
}

fn empty_dir(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        fs::remove_file(entry?.path())?;
    }
    Ok(())
}
