//! The check of a folder made for an auditor: the chain of its record, the anchor, the list of its
//! files and every stored prompt, answer and draft.
//!
//! The folder holds [`MANIFEST_NAME`], `record/`, `content/` when stored content is included, and other
//! files that the list names. docs/evidence-schema.md gives its form. [`verify_export`] treats the
//! folder as untrusted input: it opens a listed file only after a walk of the folder has seen that
//! same path as a regular file, it follows no link, and it writes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::writer::hex;
use crate::{Error, ZERO_FINGERPRINT, is_digest, read_chain, record_files, record_number};

/// The name of the file list in the folder.
pub const MANIFEST_NAME: &str = "manifest.json";

/// The size limit of the file list. An entry takes about 230 bytes, so it holds about 70,000.
pub const MAX_MANIFEST_BYTES: u64 = 16 << 20;

/// The size limit of an anchor file.
const MAX_ANCHOR_BYTES: u64 = 4096;

/// The length limit of a listed path, in bytes.
const MAX_PATH_BYTES: usize = 255;

/// The length limit of the detail of an error, in bytes.
const MAX_DETAIL_BYTES: usize = 1024;

/// The list of the files of an audit folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Whether the folder holds the stored content.
    pub content: bool,
    /// The export time, not empty. Nothing else checks it.
    pub exported: String,
    /// Every other file of the folder, sorted by path in byte order.
    pub files: Vec<FileEntry>,
    /// The installation identifier of the last record line, or none for a record with no line.
    pub installation: Option<String>,
    /// The last fingerprint of the record, or 64 zeros for a record with no line.
    pub last_fingerprint: String,
    /// The release tag of the binary that wrote the folder, if it has one. Nothing checks it.
    pub release: Option<String>,
}

/// One file of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The path from the folder, with `/` between its parts.
    pub path: String,
    /// The SHA-256 of the file, in lower-case hexadecimal.
    pub sha256: String,
    /// The size of the file in bytes.
    pub size: u64,
}

impl Manifest {
    /// The canonical text of the list: JSON with sorted keys, indented by two spaces, and one
    /// line feed at the end. The reader accepts no other spelling.
    pub fn to_text(&self) -> String {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|f| json!({"path": f.path, "sha256": f.sha256, "size": f.size}))
            .collect();
        let list = json!({
            "content": self.content,
            "exported": self.exported,
            "files": files,
            "installation": self.installation,
            "last_fingerprint": self.last_fingerprint,
            "release": self.release,
        });
        // The alternate form is serde_json's pretty form.
        format!("{list:#}\n")
    }

    /// Parses the list and checks its form and its paths. It looks at no file.
    fn parse(bytes: &[u8]) -> Result<Manifest, Problem> {
        let invalid = |detail: String| ("manifest_invalid", detail);
        let value: Value = serde_json::from_slice(bytes).map_err(|e| invalid(e.to_string()))?;
        let list = Manifest::from_value(&value)
            .map_err(|key| invalid(format!("{key} is missing or has a wrong type")))?;
        if let Some(f) = list.files.iter().find(|f| !path_allowed(&f.path)) {
            return Err(("path_refused", f.path.clone()));
        }
        // Covers unknown and duplicate keys, whitespace and the encoding of every value.
        if list.to_text().as_bytes() != bytes {
            return Err(invalid("not the canonical form of its fields".into()));
        }
        if list.exported.is_empty() {
            return Err(invalid("exported is empty".into()));
        }
        if !is_digest(&list.last_fingerprint) {
            return Err(invalid("last_fingerprint is not a fingerprint".into()));
        }
        for f in &list.files {
            if !is_digest(&f.sha256) {
                return Err(invalid(format!("sha256 of {} is not a digest", f.path)));
            }
            if !list.path_has_a_place(&f.path) {
                return Err(invalid(format!("{} cannot be in the list", f.path)));
            }
        }
        if let Some(pair) = list.files.windows(2).find(|w| w[0].path >= w[1].path) {
            return Err(invalid(format!("{} is out of order", pair[1].path)));
        }
        Ok(list)
    }

    /// The fields of the list, or the name of the first one that is missing or has a wrong type.
    fn from_value(value: &Value) -> Result<Manifest, &'static str> {
        let string = |v: &Value, key| v[key].as_str().map(str::to_string).ok_or(key);
        let nullable = |key: &'static str| match value.get(key) {
            Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            _ => Err(key),
        };
        let mut files = Vec::new();
        for f in value["files"].as_array().ok_or("files")? {
            files.push(FileEntry {
                path: string(f, "path")?,
                sha256: string(f, "sha256")?,
                size: f["size"].as_u64().ok_or("size")?,
            });
        }
        Ok(Manifest {
            content: value["content"].as_bool().ok_or("content")?,
            exported: string(value, "exported")?,
            files,
            installation: nullable("installation")?,
            last_fingerprint: string(value, "last_fingerprint")?,
            release: nullable("release")?,
        })
    }

    /// Whether a file can have this path: `record/` holds only record files and `content/` only
    /// files named by a digest, so nothing sits beside the evidence that the record does not
    /// cover. The list does not list itself.
    fn path_has_a_place(&self, path: &str) -> bool {
        match path.split_once('/') {
            Some(("record", name)) => record_number(name).is_some(),
            Some(("content", name)) => self.content && is_digest(name),
            Some(_) => true,
            None => ![MANIFEST_NAME, "record", "content"].contains(&path),
        }
    }

    /// The entries under `content/`, each with its file name.
    fn content_files(&self) -> impl Iterator<Item = (&str, &FileEntry)> {
        self.files
            .iter()
            .filter_map(|f| Some((f.path.strip_prefix("content/")?, f)))
    }
}

/// Whether a listed path is relative, short and made of plain names only.
fn path_allowed(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// The fields of a parsed record line that name a file of the stored content, each with its
/// digest. The error names a field that is missing or holds no digest.
///
/// `intent` and `approval` are limited by their action, because the lines of a fix have the same
/// kinds and no such field.
pub fn content_fields(line: &Value) -> Result<Vec<(&'static str, &str)>, String> {
    // Each field with its pointer, and whether it can be null.
    let fields: &[(&'static str, &str, bool)] =
        match (line["kind"].as_str(), line["action"].as_str()) {
            (Some("intent"), Some("model_call")) => &[
                ("inputs.prompt_sha256", "/inputs/prompt_sha256", false),
                ("inputs.input_sha256", "/inputs/input_sha256", false),
            ],
            (Some("model_call"), _) => &[("outputs.output_sha256", "/outputs/output_sha256", true)],
            (Some("draft"), _) => &[("outputs.digest", "/outputs/digest", false)],
            (Some("approval"), Some("check_approve")) => {
                &[("inputs.digest", "/inputs/digest", false)]
            }
            _ => &[],
        };
    let mut named = Vec::new();
    for (name, pointer, null_allowed) in fields {
        match line.pointer(pointer) {
            Some(Value::Null) if *null_allowed => {}
            Some(Value::String(s)) if is_digest(s) => named.push((*name, s.as_str())),
            _ => return Err(format!("{name} is missing or not a digest")),
        }
    }
    Ok(named)
}

/// Where the caller says that the file list and the stored content are.
#[derive(Debug, Clone, Copy)]
pub struct ListPaths<'a> {
    /// The content folder. It is not read when the list says that content is left out.
    pub content: &'a Path,
    /// The file list. Its folder is the audit folder.
    pub manifest: &'a Path,
}

/// What a check that passed found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The last fingerprint of the record.
    pub fingerprint: String,
    /// The number of listed files, or none when no list was given.
    pub manifest_files: Option<usize>,
    /// The number of content files, or none when the list says that content is left out or no
    /// list was given.
    pub content_files: Option<usize>,
}

/// The first check that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditError {
    /// `chain`, `anchor`, `manifest` or `content`.
    pub check: &'static str,
    /// The reason, a fixed word. docs/evidence-schema.md lists them.
    pub reason: &'static str,
    /// What is wrong and where, in printable ASCII and at most 1024 bytes. A longer text is cut and
    /// ends in `...`.
    pub detail: String,
    /// The last fingerprint of the record, when the chain check passed.
    pub fingerprint: Option<String>,
}

impl AuditError {
    fn new(check: &'static str, fingerprint: Option<&str>, (reason, detail): Problem) -> Self {
        // The detail can hold text of the folder, which can be as long as a file and must not reach
        // a terminal as control characters.
        const CUT: &str = "...";
        let mut printable = String::new();
        for c in detail.chars() {
            let end = printable.len();
            if matches!(c, ' '..='~') {
                printable.push(c);
            } else {
                printable.extend(c.escape_default());
            }
            if printable.len() > MAX_DETAIL_BYTES - CUT.len() {
                printable.truncate(end);
                printable.push_str(CUT);
                break;
            }
        }
        AuditError {
            check,
            reason,
            detail: printable,
            fingerprint: fingerprint.map(str::to_string),
        }
    }
}

/// A reason and its detail.
type Problem = (&'static str, String);

/// Checks a record folder, and with `list` the whole audit folder around it, and stops at the
/// first failure.
///
/// The order: the form of the list and a walk of the folder, the chain, the anchor, the listed
/// values, sizes and digests, and last the content files against the lines that name them. The
/// walk comes before the chain, because the chain reader follows links. With a list, an anchor from
/// inside the audit folder fails, because it proves nothing. Without a list, only the chain and the
/// anchor are checked, and a folder with no record file or with the names of an audit folder fails.
pub fn verify_export(
    record: &Path,
    list: Option<ListPaths<'_>>,
    anchor: Option<&Path>,
) -> Result<Report, AuditError> {
    let folder = match list {
        Some(paths) => {
            Some(open_folder(record, paths).map_err(|p| AuditError::new("manifest", None, p))?)
        }
        None => {
            check_record_files(record).map_err(|p| AuditError::new("chain", None, p))?;
            None
        }
    };
    let chain = Chain::read(record).map_err(|p| AuditError::new("chain", None, p))?;
    let failed = |check, problem| AuditError::new(check, Some(&chain.fingerprint), problem);
    if let Some(anchor) = anchor {
        let root = folder.as_ref().map(|(root, _)| root.as_path());
        // One open file for the comparison and the read, so that nobody can swap it in between.
        let (file, id) = open_anchor(anchor, root).map_err(|p| failed("anchor", p))?;
        if let (Some(paths), Some((root, manifest))) = (list, &folder)
            && holds_file(root, manifest, paths.manifest, id).map_err(|p| failed("manifest", p))?
        {
            return Err(failed("anchor", anchor_inside(anchor)));
        }
        check_anchor(file, anchor, &chain.fingerprint).map_err(|p| failed("anchor", p))?;
    }
    let mut report = Report {
        fingerprint: chain.fingerprint.clone(),
        manifest_files: None,
        content_files: None,
    };
    if let Some((root, manifest)) = folder {
        check_entries(&root, &manifest, &chain).map_err(|p| failed("manifest", p))?;
        report.manifest_files = Some(manifest.files.len());
        if manifest.content {
            check_content(&manifest, &chain).map_err(|p| failed("content", p))?;
            report.content_files = Some(manifest.content_files().count());
        }
    }
    Ok(report)
}

/// Reads the list, walks its folder and compares the arguments with the folder. Returns the
/// canonical path of the folder and the list. It opens no file but the list.
fn open_folder(record: &Path, paths: ListPaths<'_>) -> Result<(PathBuf, Manifest), Problem> {
    let manifest = read_list(paths.manifest)?;
    let root = match paths.manifest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    walk(root, &manifest)?;
    let canonical = |path: &Path| {
        fs::canonicalize(path).map_err(|e| ("folder_mismatch", format!("{}: {e}", path.display())))
    };
    let real_root = canonical(root)?;
    let mut arguments = vec![("record", record)];
    if manifest.content {
        arguments.push(("content", paths.content));
    }
    for (name, path) in arguments {
        if canonical(path)? != real_root.join(name) {
            return Err((
                "folder_mismatch",
                format!(
                    "{} is not the folder {name} beside the file list",
                    path.display()
                ),
            ));
        }
    }
    Ok((real_root, manifest))
}

fn read_list(path: &Path) -> Result<Manifest, Problem> {
    let unreadable = |e| ("manifest_unreadable", format!("{}: {e}", path.display()));
    let kind = fs::symlink_metadata(path).map_err(unreadable)?.file_type();
    refuse_special(kind, &path.display().to_string())?;
    let bytes = File::open(path)
        .and_then(|file| read_up_to(file, MAX_MANIFEST_BYTES))
        .map_err(unreadable)?;
    let Some(bytes) = bytes else {
        return Err((
            "manifest_too_large",
            format!("{}: more than {MAX_MANIFEST_BYTES} bytes", path.display()),
        ));
    };
    Manifest::parse(&bytes)
}

/// The bytes of an open file, or none when it has more than `limit`.
fn read_up_to(file: File, limit: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

/// Refuses a file type that is a link or not a regular file.
fn refuse_special(kind: fs::FileType, name: &str) -> Result<(), Problem> {
    if kind.is_symlink() {
        Err(("link_refused", format!("{name} is a link")))
    } else if !kind.is_file() {
        Err(("special_refused", format!("{name} is not a regular file")))
    } else {
        Ok(())
    }
}

/// Compares the names in the folder with the list, both ways. It opens no file and follows no
/// link.
fn walk(root: &Path, manifest: &Manifest) -> Result<(), Problem> {
    let mut missing: BTreeSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    // The folders that may exist. record/ and content/ may be empty.
    let mut folders = BTreeSet::from(["record"]);
    if manifest.content {
        folders.insert("content");
    }
    for f in &manifest.files {
        folders.extend(f.path.match_indices('/').map(|(i, _)| &f.path[..i]));
    }
    let mut pending = vec![String::new()];
    while let Some(folder) = pending.pop() {
        let unreadable = |e| {
            (
                "file_unreadable",
                format!("{}/{folder}: {e}", root.display()),
            )
        };
        let mut entries = Vec::new();
        for entry in fs::read_dir(root.join(&folder)).map_err(unreadable)? {
            let entry = entry.map_err(unreadable)?;
            // The type of the entry itself: a link is not followed.
            entries.push((entry.file_name(), entry.file_type().map_err(unreadable)?));
        }
        // The same folder always gives the same first failure.
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, kind) in entries {
            // A name that is not UTF-8 gets a replacement character, which no listed path has.
            let name = name.to_string_lossy();
            let path = if folder.is_empty() {
                name.into_owned()
            } else {
                format!("{folder}/{name}")
            };
            if kind.is_dir() {
                if !folders.contains(path.as_str()) {
                    return Err(("file_unlisted", format!("{path} is not in the file list")));
                }
                pending.push(path);
                continue;
            }
            refuse_special(kind, &path)?;
            if !missing.remove(path.as_str()) && path != MANIFEST_NAME {
                return Err(("file_unlisted", format!("{path} is not in the file list")));
            }
        }
    }
    match missing.first() {
        Some(path) => Err(("file_missing", format!("{path} is in the file list only"))),
        None => Ok(()),
    }
}

/// Refuses a folder that is not a record folder, and a record file that is a link or not a regular
/// file, for a record with no file list. The chain reader ignores other names, so it would pass a
/// wrong folder as an empty record, and an audit folder on the record files that lie beside its
/// folder `record`.
fn check_record_files(record: &Path) -> Result<(), Problem> {
    let files = record_files(record).map_err(record_problem)?;
    let refused = |what: &str| {
        (
            "record_missing",
            format!(
                "{} holds {what}; for an audit folder, give --content <dir>, \
                 --manifest <file> and its folder record",
                record.display()
            ),
        )
    };
    if files.is_empty() {
        return Err(refused("no record file"));
    }
    for name in [MANIFEST_NAME, "record"] {
        // A link counts too, also one that leads nowhere.
        match fs::symlink_metadata(record.join(name)) {
            Ok(_) => return Err(refused(&format!("{name}, as an audit folder does"))),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(record_problem(e.into())),
        }
    }
    for file in files {
        let kind = fs::symlink_metadata(&file)
            .map_err(|e| record_problem(e.into()))?
            .file_type();
        refuse_special(kind, &file.display().to_string())?;
    }
    Ok(())
}

fn record_problem(e: Error) -> Problem {
    (e.reason(), e.to_string())
}

/// What one pass over the record collects.
struct Chain {
    fingerprint: String,
    /// The installation of the last line.
    installation: Option<String>,
    /// Each digest of a content field, with the first line and field that name it.
    named: BTreeMap<String, String>,
    /// The first content field that names no digest. It fails the content check only.
    bad_field: Option<String>,
}

impl Chain {
    fn read(record: &Path) -> Result<Chain, Problem> {
        let mut chain = Chain {
            fingerprint: ZERO_FINGERPRINT.to_string(),
            installation: None,
            named: BTreeMap::new(),
            bad_field: None,
        };
        let fingerprint = read_chain(record, |line| {
            chain.installation = line["installation"].as_str().map(str::to_string);
            let seq = &line["seq"];
            match content_fields(&line) {
                Ok(fields) => {
                    for (field, digest) in fields {
                        chain
                            .named
                            .entry(digest.to_string())
                            .or_insert_with(|| format!("seq {seq} {field}"));
                    }
                }
                Err(problem) => {
                    chain
                        .bad_field
                        .get_or_insert_with(|| format!("seq {seq}: {problem}"));
                }
            }
        })
        .map_err(record_problem)?;
        chain.fingerprint = fingerprint;
        Ok(chain)
    }
}

/// The device and the inode of a file, which are the same under each of its paths.
type FileId = (u64, u64);

fn file_id(metadata: &fs::Metadata) -> FileId {
    (metadata.dev(), metadata.ino())
}

/// The person who made the folder chose an anchor in it, so it proves nothing.
fn anchor_inside(path: &Path) -> Problem {
    (
        "anchor_inside",
        format!("{} is a file of the audit folder", path.display()),
    )
}

/// Opens the anchor. With `root`, the canonical path of the audit folder, it refuses an anchor
/// whose canonical path is in that folder. One file can have several canonical paths, through a
/// hard link or a second mount, so the caller also looks for the open file with [`holds_file`].
fn open_anchor(path: &Path, root: Option<&Path>) -> Result<(File, FileId), Problem> {
    let invalid = |e: std::io::Error| ("anchor_invalid", format!("{}: {e}", path.display()));
    if let Some(root) = root {
        match fs::canonicalize(path) {
            Ok(real) if real.starts_with(root) => return Err(anchor_inside(path)),
            Ok(_) => {}
            // The open below reports a missing file. It opens a pipe of the shell, which has no
            // canonical path on Linux.
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(invalid(e)),
        }
    }
    let file = File::open(path).map_err(invalid)?;
    let id = file_id(&file.metadata().map_err(invalid)?);
    Ok((file, id))
}

/// Whether `id` is the file list at `list` or a file that the list names. The walk has shown that
/// the folder `root` holds no other file.
fn holds_file(root: &Path, manifest: &Manifest, list: &Path, id: FileId) -> Result<bool, Problem> {
    let listed = manifest.files.iter().map(|f| root.join(&f.path));
    for path in std::iter::once(list.to_path_buf()).chain(listed) {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|e| ("file_unreadable", format!("{}: {e}", path.display())))?;
        if file_id(&metadata) == id {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_anchor(file: File, path: &Path, fingerprint: &str) -> Result<(), Problem> {
    let invalid = |detail: &str| ("anchor_invalid", format!("{}: {detail}", path.display()));
    let bytes = read_up_to(file, MAX_ANCHOR_BYTES)
        .map_err(|e| invalid(&e.to_string()))?
        .ok_or_else(|| invalid(&format!("more than {MAX_ANCHOR_BYTES} bytes")))?;
    let anchor = std::str::from_utf8(&bytes)
        .map(str::trim)
        .ok()
        .filter(|text| is_digest(text))
        .ok_or_else(|| invalid("not 64 lower-case hexadecimal characters"))?;
    if anchor != fingerprint {
        return Err((
            "anchor_mismatch",
            format!("the last fingerprint is {fingerprint}, the anchor {anchor}"),
        ));
    }
    Ok(())
}

/// Compares the values of the list with the record, then the size of every file, then the
/// digest of every file.
fn check_entries(root: &Path, manifest: &Manifest, chain: &Chain) -> Result<(), Problem> {
    if manifest.last_fingerprint != chain.fingerprint {
        return Err((
            "fingerprint_mismatch",
            format!(
                "the last fingerprint is {}, in the file list {}",
                chain.fingerprint, manifest.last_fingerprint
            ),
        ));
    }
    if manifest.installation != chain.installation {
        let name = |i: &Option<String>| i.clone().unwrap_or_else(|| "null".into());
        return Err((
            "installation_mismatch",
            format!(
                "the installation of the last line is {}, in the file list {}",
                name(&chain.installation),
                name(&manifest.installation)
            ),
        ));
    }
    let unreadable = |path: &str, e| ("file_unreadable", format!("{path}: {e}"));
    for f in &manifest.files {
        let size = fs::symlink_metadata(root.join(&f.path))
            .map_err(|e| unreadable(&f.path, e))?
            .len();
        if size != f.size {
            return Err((
                "size_mismatch",
                format!("{} has {size} bytes, in the file list {}", f.path, f.size),
            ));
        }
    }
    for f in &manifest.files {
        let digest = file_digest(&root.join(&f.path)).map_err(|e| unreadable(&f.path, e))?;
        if digest != f.sha256 {
            // The name of a content file is a third value: when the bytes still match it, the
            // entry of the list is the one that changed.
            let entry_edited = f.path.strip_prefix("content/") == Some(digest.as_str());
            return Err((
                if entry_edited {
                    "entry_mismatch"
                } else {
                    "digest_mismatch"
                },
                format!(
                    "{} has the digest {digest}, in the file list {}",
                    f.path, f.sha256
                ),
            ));
        }
    }
    Ok(())
}

/// The SHA-256 of a file, read in pieces of 64 KiB.
fn file_digest(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut piece = vec![0; 64 << 10];
    loop {
        match file.read(&mut piece) {
            Ok(0) => return Ok(hex(&hasher.finalize())),
            Ok(n) => hasher.update(&piece[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Compares the content files with their names and with the lines that name them. The digests of
/// the list are those of the files: [`check_entries`] has compared them.
fn check_content(manifest: &Manifest, chain: &Chain) -> Result<(), Problem> {
    let mut present = BTreeSet::new();
    for (name, f) in manifest.content_files() {
        if name != f.sha256 {
            return Err((
                "content_name_mismatch",
                format!("{} has the digest {}", f.path, f.sha256),
            ));
        }
        present.insert(name);
    }
    if let Some(problem) = &chain.bad_field {
        return Err(("content_field_invalid", problem.clone()));
    }
    for (digest, line) in &chain.named {
        if !present.contains(digest.as_str()) {
            return Err((
                "content_missing",
                format!("content/{digest}, which {line} names"),
            ));
        }
    }
    match present
        .iter()
        .find(|name| !chain.named.contains_key(**name))
    {
        Some(name) => Err((
            "content_unnamed",
            format!("no record line names content/{name}"),
        )),
        None => Ok(()),
    }
}
