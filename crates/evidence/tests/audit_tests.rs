//! Tests of the check of an audit folder, on copies of the fixed sample in
//! `tests/sample/audit/`. Each case changes one thing in a copy and asserts the check that fails and
//! its reason. A folder is "listed again" when the test writes its file list anew to match a
//! change, as a person who hides an edit does.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use evidence::audit::{
    AuditError, FileEntry, ListPaths, MANIFEST_NAME, MAX_MANIFEST_BYTES, Manifest, Report,
    content_fields, verify_export,
};
use evidence::{Event, Kind, State, Writer, ZERO_FINGERPRINT, fingerprint, read_all, verify_chain};
use serde_json::{Value, json};

#[path = "../../cli/tests/support/skip.rs"]
mod skip;

const INSTALLATION: &str = "inst-audit-sample";
const RECORD_1: &str = "record/evidence-000001.jsonl";
const RECORD_2: &str = "record/evidence-000002.jsonl";

/// The stored content of the sample. The prompt and the advisory have the same length, so a test
/// can swap them without a change of size.
const PROMPT: &str = "Give the package and the fixed version that this advisory names.\n";
const ADVISORY: &str = "Example advisory: libexample before 1.2.3-1 reads past a buffer.\n";
const ANSWER: &str = "{\"fixed_version\":\"1.2.3-1\",\"package\":\"libexample\"}\n";
const DRAFT: &str =
    "id = \"libexample-advisory\"\npackage = \"libexample\"\nfixed_version = \"1.2.3-1\"\n";

const README: &str = "A made-up audit folder of Seawall, for tests.

Check it from inside this folder, with the anchor kept elsewhere:

    seawall evidence verify --anchor <file> --content content --manifest manifest.json record
";

fn sample() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sample/audit")
}

fn blessing() -> bool {
    std::env::var("EVIDENCE_BLESS").as_deref() == Ok("1")
}

/// A line of the sample, with no fields yet.
fn event(minute: u32, kind: Kind, state: Option<State>, action: &str) -> Event {
    Event {
        version: 4,
        installation: INSTALLATION.into(),
        time: format!("2026-12-21T09:{minute:02}:00Z"),
        corr: Some("corr-1".into()),
        kind,
        component: Some("gateway".into()),
        target: None,
        action: Some(action.into()),
        inputs: json!({}),
        outputs: json!({}),
        state,
    }
}

/// One line of each kind that names stored content, a call with no answer and a line with no
/// content field.
fn sample_events() -> Vec<Event> {
    let mut intent = event(0, Kind::Intent, None, "model_call");
    intent.inputs = json!({
        "prompt_sha256": fingerprint(PROMPT),
        "input_sha256": fingerprint(ADVISORY),
        "config_sha256": "4".repeat(64),
    });
    let mut answered = event(1, Kind::ModelCall, Some(State::Answered), "draft_new");
    answered.inputs = intent.inputs.clone();
    answered.outputs = json!({"output_sha256": fingerprint(ANSWER), "reason": null});
    let mut draft = event(2, Kind::Draft, None, "draft_new");
    draft.inputs = json!({"id": "libexample-advisory", "origin": "model"});
    draft.outputs = json!({"digest": fingerprint(DRAFT), "valid": true});
    let mut approval = event(3, Kind::Approval, None, "check_approve");
    approval.inputs = json!({"digest": fingerprint(DRAFT)});
    let mut failed = event(4, Kind::ModelCall, Some(State::Failed), "draft_new");
    failed.outputs = json!({"output_sha256": null, "reason": "timeout"});
    let mut check = event(5, Kind::Check, Some(State::Clean), "check");
    check.target = Some("host-a".into());
    vec![intent, answered, draft, approval, failed, check]
}

/// A folder of its own under the system temporary folder, removed when the test ends. The audit
/// folder is `export/` in it, so an anchor or another file can lie outside the audit folder.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Folder {
    fn empty() -> Folder {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("evidence-audit-tests-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("export")).unwrap();
        Folder(path)
    }

    /// An audit folder with these lines, half of them in each of two files, and these contents.
    fn written(events: &[Event], contents: &[&str]) -> Folder {
        let folder = Folder::empty();
        for pair in events.chunks(events.len().div_ceil(2).max(1)) {
            // A limit of one byte starts a new file, and a large one goes on in the last file.
            for (i, e) in pair.iter().enumerate() {
                let limit = if i == 0 { 1 } else { 1 << 20 };
                let mut w = Writer::open(folder.path("record"), limit).unwrap();
                w.append(e).unwrap();
            }
        }
        fs::create_dir_all(folder.path("record")).unwrap();
        fs::create_dir(folder.path("content")).unwrap();
        for text in contents {
            folder.write(&content_path(text), text);
        }
        folder.write("README.txt", README);
        folder.list_again();
        folder
    }

    /// A copy of the sample, or none under EVIDENCE_BLESS=1, when another test rewrites it.
    #[track_caller]
    fn sample() -> Option<Folder> {
        if blessing() {
            skip::skip("EVIDENCE_BLESS=1 rewrites the sample");
            return None;
        }
        let folder = Folder::empty();
        for (path, bytes) in tree(&sample().join("export")) {
            let to = folder.path(&path);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::write(to, bytes).unwrap();
        }
        fs::copy(sample().join("last-fingerprint"), folder.anchor()).unwrap();
        Some(folder)
    }

    /// A path in the audit folder.
    fn path(&self, path: &str) -> PathBuf {
        self.0.join("export").join(path)
    }

    fn anchor(&self) -> PathBuf {
        self.0.join("anchor")
    }

    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.path(path), bytes).unwrap();
    }

    /// Replaces the one place of `old` in a file.
    fn replace(&self, path: &str, old: &str, new: &str) {
        let text = fs::read_to_string(self.path(path)).unwrap();
        assert_eq!(text.matches(old).count(), 1, "{old} in {path}");
        self.write(path, text.replace(old, new));
    }

    /// The file list that matches the files of the folder.
    fn listing(&self) -> Manifest {
        let mut files = tree(&self.path(""));
        files.remove(MANIFEST_NAME);
        let record = self.path("record");
        let last = read_all(&record)
            .ok()
            .and_then(|lines| lines.last().cloned());
        Manifest {
            content: self.path("content").exists(),
            exported: "2026-12-21T10:00:00Z".into(),
            files: files
                .into_iter()
                .map(|(path, bytes)| FileEntry {
                    path,
                    sha256: fingerprint(std::str::from_utf8(&bytes).unwrap()),
                    size: bytes.len() as u64,
                })
                .collect(),
            installation: last.map(|l| l["installation"].as_str().unwrap().to_string()),
            last_fingerprint: verify_chain(&record).unwrap_or_else(|_| ZERO_FINGERPRINT.into()),
            release: None,
        }
    }

    fn list_again(&self) {
        self.write(MANIFEST_NAME, self.listing().to_text());
    }

    /// Writes the matching file list with one change.
    fn list_with(&self, change: impl FnOnce(&mut Manifest)) {
        let mut list = self.listing();
        change(&mut list);
        self.write(MANIFEST_NAME, list.to_text());
    }

    fn check(&self, anchor: Option<&Path>) -> Result<Report, AuditError> {
        self.check_with("record", "content", anchor)
    }

    fn check_with(
        &self,
        record: &str,
        content: &str,
        anchor: Option<&Path>,
    ) -> Result<Report, AuditError> {
        let paths = ListPaths {
            content: &self.path(content),
            manifest: &self.path(MANIFEST_NAME),
        };
        verify_export(&self.path(record), Some(paths), anchor)
    }

    /// Asserts that the check without an anchor fails so, and returns the detail.
    #[track_caller]
    fn fails(&self, check: &str, reason: &str) -> String {
        failed(self.check(None), check, reason)
    }
}

#[track_caller]
fn failed(result: Result<Report, AuditError>, check: &str, reason: &str) -> String {
    let e = result.expect_err("the check passed");
    assert_eq!((e.check, e.reason), (check, reason), "{}", e.detail);
    e.detail
}

fn content_path(text: &str) -> String {
    format!("content/{}", fingerprint(text))
}

/// Every file under `root` with its bytes, by path.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                files.insert(name.to_string(), fs::read(&path).unwrap());
            }
        }
    }
    files
}

fn mkfifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// The sample written by the crate: the files are exactly those of `tests/sample/audit/export`, byte
/// for byte, and the last fingerprint is in `tests/sample/audit/last-fingerprint`.
///
/// With the environment variable `EVIDENCE_BLESS=1`, the test writes the sample instead of comparing
/// it. Use it only after an intended change of the format.
#[test]
fn audit_sample_written_by_the_crate() {
    assert_eq!(PROMPT.len(), ADVISORY.len());
    let folder = Folder::written(&sample_events(), &[PROMPT, ADVISORY, ANSWER, DRAFT]);
    let anchor = format!("{}\n", folder.listing().last_fingerprint);
    let written = tree(&folder.path(""));
    assert_eq!(written.len(), 8);
    assert!(written.contains_key(RECORD_2));
    let export = sample().join("export");
    if blessing() {
        let _ = fs::remove_dir_all(&export);
        for (path, bytes) in &written {
            let to = export.join(path);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::write(to, bytes).unwrap();
        }
        fs::write(sample().join("last-fingerprint"), anchor).unwrap();
        return;
    }
    assert!(written == tree(&export), "the files differ from the sample");
    assert_eq!(
        fs::read_to_string(sample().join("last-fingerprint")).unwrap(),
        anchor
    );
}

#[test]
fn the_sample_passes() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let expected = Report {
        fingerprint: folder.listing().last_fingerprint,
        manifest_files: Some(7),
        content_files: Some(4),
    };
    let before = tree(&folder.path(""));
    // A second run gives the same result.
    for _ in 0..2 {
        assert_eq!(folder.check(None).unwrap(), expected);
        assert_eq!(folder.check(Some(&folder.anchor())).unwrap(), expected);
    }
    assert!(before == tree(&folder.path("")));
}

#[test]
fn a_changed_record_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    folder.replace(RECORD_1, "09:01:00Z", "09:01:09Z");
    let e = folder.check(None).unwrap_err();
    assert_eq!((e.check, e.reason), ("chain", "record_broken"));
    assert_eq!(e.fingerprint, None);

    // No later line covers the last line, so the list and the anchor show the edit.
    let folder = Folder::sample().unwrap();
    folder.replace(RECORD_2, "09:05:00Z", "09:05:09Z");
    folder.fails("manifest", "fingerprint_mismatch");
    let e = folder.check(Some(&folder.anchor())).unwrap_err();
    assert_eq!((e.check, e.reason), ("anchor", "anchor_mismatch"));
    assert_eq!(e.fingerprint, Some(folder.listing().last_fingerprint));
    // Listed again, only the anchor shows it.
    folder.list_again();
    folder.check(None).unwrap();
    failed(
        folder.check(Some(&folder.anchor())),
        "anchor",
        "anchor_mismatch",
    );

    let folder = Folder::sample().unwrap();
    fs::remove_file(folder.path(RECORD_2)).unwrap();
    assert!(folder.fails("manifest", "file_missing").contains(RECORD_2));

    let folder = Folder::sample().unwrap();
    let text = fs::read_to_string(folder.path(RECORD_2)).unwrap();
    folder.write(RECORD_2, &text[..text.len() - 20]);
    folder.list_again();
    folder.fails("chain", "record_malformed");
}

#[test]
fn a_wrong_anchor_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let anchor = folder.anchor();
    fs::write(&anchor, format!("{}\n", "a".repeat(64))).unwrap();
    failed(folder.check(Some(&anchor)), "anchor", "anchor_mismatch");
    let good = folder.listing().last_fingerprint;
    for bad in [
        "not a fingerprint\n".to_string(),
        String::new(),
        good[..40].to_string(),
        good.to_uppercase(),
        format!("{good}{}", " ".repeat(4096)),
    ] {
        fs::write(&anchor, bad).unwrap();
        failed(folder.check(Some(&anchor)), "anchor", "anchor_invalid");
    }
    // Whitespace around the fingerprint is ignored.
    fs::write(&anchor, format!(" {good}\r\n")).unwrap();
    folder.check(Some(&anchor)).unwrap();
    fs::remove_file(&anchor).unwrap();
    failed(folder.check(Some(&anchor)), "anchor", "anchor_invalid");
}

#[test]
fn an_anchor_in_the_folder_is_refused() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    // The file list names the anchor, so only its place is wrong.
    fs::copy(folder.anchor(), folder.path("last-fingerprint")).unwrap();
    folder.list_again();
    folder.check(None).unwrap();
    let link = folder.0.join("link");
    symlink(folder.path("last-fingerprint"), &link).unwrap();
    for inside in [
        folder.path("last-fingerprint"),
        folder.path("record/../last-fingerprint"),
        folder.path(RECORD_2),
        folder.path(MANIFEST_NAME),
        link,
    ] {
        let e = folder.check(Some(&inside)).unwrap_err();
        assert_eq!((e.check, e.reason), ("anchor", "anchor_inside"));
        assert!(e.detail.contains(inside.to_str().unwrap()), "{}", e.detail);
        assert_eq!(e.fingerprint, Some(folder.listing().last_fingerprint));
    }

    // A folder beside it whose name starts the same is another folder.
    let beside = folder.0.join("export-anchors");
    fs::create_dir(&beside).unwrap();
    fs::copy(folder.anchor(), beside.join("anchor")).unwrap();
    folder.check(Some(&beside.join("anchor"))).unwrap();
}

/// One file can have more than one canonical path, so its device and inode decide too.
#[test]
fn an_anchor_in_the_folder_is_refused_under_another_path() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    fs::copy(folder.anchor(), folder.path("last-fingerprint")).unwrap();
    folder.list_again();
    #[track_caller]
    fn refused(folder: &Folder, anchor: &Path) {
        let detail = failed(folder.check(Some(anchor)), "anchor", "anchor_inside");
        assert!(detail.contains(anchor.to_str().unwrap()), "{detail}");
    }
    let hard = folder.0.join("hard");
    for path in ["last-fingerprint", RECORD_2, MANIFEST_NAME] {
        fs::hard_link(folder.path(path), &hard).unwrap();
        refused(&folder, &hard);
        fs::remove_file(&hard).unwrap();
    }
    // On macOS, this path has a canonical form of its own.
    let open = File::open(folder.path("last-fingerprint")).unwrap();
    refused(
        &folder,
        &PathBuf::from(format!("/dev/fd/{}", open.as_raw_fd())),
    );
    // macOS shows the files of the data volume under this prefix as well.
    #[cfg(target_os = "macos")]
    {
        let data = |path: PathBuf| {
            let real = fs::canonicalize(path).unwrap();
            Path::new("/System/Volumes/Data").join(real.strip_prefix("/").unwrap())
        };
        let inside = data(folder.path("last-fingerprint"));
        assert_eq!(fs::canonicalize(&inside).unwrap(), inside);
        refused(&folder, &inside);
        // The other way around: the folder under the prefix, the anchor by its usual path.
        let export = data(folder.path(""));
        let paths = ListPaths {
            content: &export.join("content"),
            manifest: &export.join(MANIFEST_NAME),
        };
        let anchor = folder.path("last-fingerprint");
        failed(
            verify_export(&export.join("record"), Some(paths), Some(&anchor)),
            "anchor",
            "anchor_inside",
        );
        folder.check(Some(&data(folder.anchor()))).unwrap();
    }

    // A copy is another file, which the check cannot tell from an anchor kept elsewhere.
    fs::copy(folder.path("last-fingerprint"), &hard).unwrap();
    folder.check(Some(&hard)).unwrap();
}

/// A listed file whose folder cannot be searched has no identity to compare, so it fails as a file
/// of the folder and never passes the anchor.
#[test]
fn an_anchor_beside_an_unsearchable_folder_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let content = folder.path("content");
    fs::set_permissions(&content, fs::Permissions::from_mode(0o400)).unwrap();
    // Root searches it all the same.
    let refused = fs::metadata(folder.path(&content_path(PROMPT))).is_err();
    let result = folder.check(Some(&folder.anchor()));
    fs::set_permissions(&content, fs::Permissions::from_mode(0o700)).unwrap();
    if refused {
        let detail = failed(result, "manifest", "file_unreadable");
        assert!(detail.contains("content"), "{detail}");
    } else {
        skip::skip("root searches a folder of any mode");
    }
}

/// A shell gives `--anchor <(command)` as such a path, which has no canonical form on Linux.
#[test]
fn an_anchor_from_a_pipe_passes() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer
        .write_all(&fs::read(folder.anchor()).unwrap())
        .unwrap();
    drop(writer);
    let path = PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()));
    folder.check(Some(&path)).unwrap();
}

#[test]
fn changed_content_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let (prompt, advisory) = (content_path(PROMPT), content_path(ADVISORY));
    folder.write(&prompt, PROMPT.replace("fixed", "wrong"));
    assert!(
        folder
            .fails("manifest", "digest_mismatch")
            .contains(&prompt)
    );
    folder.list_again();
    assert!(
        folder
            .fails("content", "content_name_mismatch")
            .contains(&prompt)
    );

    // Two files swapped, of the same length.
    folder.write(&prompt, ADVISORY);
    folder.write(&advisory, PROMPT);
    folder.list_with(|list| {
        for f in &mut list.files {
            if let Some(name) = f.path.strip_prefix("content/") {
                f.sha256 = name.to_string();
            }
        }
    });
    folder.fails("manifest", "digest_mismatch");
    folder.list_again();
    folder.fails("content", "content_name_mismatch");

    let folder = Folder::sample().unwrap();
    fs::remove_file(folder.path(&prompt)).unwrap();
    assert!(folder.fails("manifest", "file_missing").contains(&prompt));
    folder.list_again();
    let detail = folder.fails("content", "content_missing");
    assert!(
        detail.contains(&prompt) && detail.contains("seq 1 inputs.prompt_sha256"),
        "{detail}"
    );

    let folder = Folder::sample().unwrap();
    let added = content_path("Not in the record.\n");
    folder.write(&added, "Not in the record.\n");
    folder.list_again();
    assert!(folder.fails("content", "content_unnamed").contains(&added));
}

#[test]
fn a_changed_entry_of_the_list_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let prompt = content_path(PROMPT);
    let entry = |list: &mut Manifest, path: &str, change: &dyn Fn(&mut FileEntry)| {
        change(list.files.iter_mut().find(|f| f.path == path).unwrap());
    };
    // Only the name of a content file tells an edited entry from an edited file.
    for (path, reason) in [
        (prompt.as_str(), "entry_mismatch"),
        ("README.txt", "digest_mismatch"),
        (RECORD_1, "digest_mismatch"),
    ] {
        folder.list_with(|list| entry(list, path, &|f| f.sha256 = "0".repeat(64)));
        assert!(folder.fails("manifest", reason).contains(path));
        folder.list_with(|list| entry(list, path, &|f| f.size += 1));
        assert!(folder.fails("manifest", "size_mismatch").contains(path));
    }
    folder.list_with(|list| list.last_fingerprint = "a".repeat(64));
    folder.fails("manifest", "fingerprint_mismatch");
    for other in [Some("another".to_string()), None] {
        folder.list_with(|list| list.installation = other);
        folder.fails("manifest", "installation_mismatch");
    }
    folder.list_again();
    folder.write(&prompt, format!("{PROMPT}More.\n"));
    assert!(folder.fails("manifest", "size_mismatch").contains(&prompt));
}

#[test]
fn a_file_that_is_not_listed_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let stray = content_path("stray");
    for path in [
        "extra.txt",
        ".DS_Store",
        "last-fingerprint",
        "record/evidence-000003.jsonl",
        "record/notes.txt",
        "content/notes.txt",
        &stray,
    ] {
        folder.write(path, "stray");
        assert!(
            folder.fails("manifest", "file_unlisted").contains(path),
            "{path}"
        );
        fs::remove_file(folder.path(path)).unwrap();
    }
    for path in ["empty", "record/empty"] {
        fs::create_dir(folder.path(path)).unwrap();
        assert!(folder.fails("manifest", "file_unlisted").contains(path));
        fs::remove_dir(folder.path(path)).unwrap();
    }
    folder.check(None).unwrap();
    // A listed file can lie in a folder of its own.
    fs::create_dir_all(folder.path("more/notes")).unwrap();
    folder.write("more/notes/a.txt", "a");
    folder.list_again();
    assert_eq!(folder.check(None).unwrap().manifest_files, Some(8));
}

#[test]
fn a_folder_without_content_passes() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    fs::remove_dir_all(folder.path("content")).unwrap();
    folder.list_again();
    let report = folder.check(Some(&folder.anchor())).unwrap();
    assert_eq!(report.manifest_files, Some(3));
    assert_eq!(report.content_files, None);
    folder.check_with("record", "missing/folder", None).unwrap();

    fs::create_dir(folder.path("content")).unwrap();
    assert!(
        folder
            .fails("manifest", "file_unlisted")
            .contains("content")
    );

    let folder = Folder::sample().unwrap();
    folder.list_with(|list| list.content = false);
    folder.fails("manifest", "manifest_invalid");
}

#[test]
fn a_path_that_leaves_the_folder_is_refused() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    // The check does not return when it opens a pipe with no writer.
    mkfifo(&folder.0.join("x"));
    let absolute = folder.0.join("x").display().to_string();
    let long = "a".repeat(256);
    for path in [
        "../x",
        &absolute,
        "/x",
        "a/../b",
        "..",
        "./a",
        "a//b",
        "a/",
        "",
        "a\\b",
        "a\nb",
        "a b",
        "caf\u{e9}",
        &long,
    ] {
        folder.list_with(|list| {
            list.files.push(FileEntry {
                path: path.into(),
                sha256: "0".repeat(64),
                size: 0,
            });
        });
        folder.fails("manifest", "path_refused");
    }
}

#[test]
fn a_link_and_a_special_file_are_refused() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let prompt = content_path(PROMPT);
    let targets = [
        folder.path("README.txt"),
        folder.path("record"),
        folder.path("nothing"),
    ];
    for place in ["", "record/", "content/"] {
        let path = format!("{place}zz");
        for target in &targets {
            symlink(target, folder.path(&path)).unwrap();
            assert!(folder.fails("manifest", "link_refused").contains(&path));
            fs::remove_file(folder.path(&path)).unwrap();
        }
        mkfifo(&folder.path(&path));
        assert!(folder.fails("manifest", "special_refused").contains(&path));
        fs::remove_file(folder.path(&path)).unwrap();
    }
    folder.check(None).unwrap();

    // Listed files with the right bytes behind a link.
    for path in [prompt.as_str(), RECORD_2, MANIFEST_NAME] {
        let folder = Folder::sample().unwrap();
        let moved = folder.0.join("moved");
        fs::rename(folder.path(path), &moved).unwrap();
        symlink(&moved, folder.path(path)).unwrap();
        assert!(folder.fails("manifest", "link_refused").contains(path));
        fs::remove_file(folder.path(path)).unwrap();
        mkfifo(&folder.path(path));
        assert!(folder.fails("manifest", "special_refused").contains(path));
    }

    // The same for a record with no file list.
    let record = folder.path("record");
    let moved = folder.0.join("moved");
    fs::rename(folder.path(RECORD_2), &moved).unwrap();
    symlink(&moved, folder.path(RECORD_2)).unwrap();
    failed(verify_export(&record, None, None), "chain", "link_refused");
    fs::remove_file(folder.path(RECORD_2)).unwrap();
    mkfifo(&folder.path(RECORD_2));
    failed(
        verify_export(&record, None, None),
        "chain",
        "special_refused",
    );
}

#[test]
fn a_list_in_another_form_is_refused() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let good = folder.listing().to_text();
    let value: Value = serde_json::from_str(&good).unwrap();
    let pretty = |v: &Value| format!("{v:#}\n");
    let with = |change: &dyn Fn(&mut Value)| {
        let mut v = value.clone();
        change(&mut v);
        pretty(&v)
    };
    assert_eq!(pretty(&value), good);
    let mut forms = vec![
        ("not JSON", "manifest\n".to_string()),
        ("an array", "[]\n".to_string()),
        ("compact", format!("{value}\n")),
        ("no line feed", good.trim_end().to_string()),
        (
            "a duplicate key",
            good.replacen(
                "  \"content\": true,",
                "  \"content\": false,\n  \"content\": true,",
                1,
            ),
        ),
        ("an unknown key", with(&|v| v["version"] = json!(1))),
        (
            "an unknown key of a file",
            with(&|v| v["files"][0]["mode"] = json!(1)),
        ),
        ("a wrong type", with(&|v| v["content"] = json!("true"))),
        (
            "a negative size",
            with(&|v| v["files"][0]["size"] = json!(-1)),
        ),
        ("an empty time", with(&|v| v["exported"] = json!(""))),
        (
            "a short fingerprint",
            with(&|v| v["last_fingerprint"] = json!("ab")),
        ),
        (
            "a short digest",
            with(&|v| v["files"][0]["sha256"] = json!("ab")),
        ),
        (
            "out of order",
            with(&|v| v["files"].as_array_mut().unwrap().reverse()),
        ),
        (
            "a path twice",
            with(&|v| {
                let first = v["files"][0].clone();
                v["files"].as_array_mut().unwrap().insert(0, first);
            }),
        ),
    ];
    for key in [
        "content",
        "exported",
        "files",
        "installation",
        "last_fingerprint",
        "release",
    ] {
        forms.push((
            key,
            with(&|v| {
                v.as_object_mut().unwrap().remove(key);
            }),
        ));
    }
    for (name, text) in forms {
        assert_ne!(text, good, "{name}");
        folder.write(MANIFEST_NAME, text);
        let e = folder.check(None).expect_err(name);
        assert_eq!(
            (e.check, e.reason),
            ("manifest", "manifest_invalid"),
            "{name}"
        );
    }
    let upper = format!("content/{}", "A".repeat(64));
    for path in [
        MANIFEST_NAME,
        "record",
        "content",
        "record/notes.txt",
        "record/evidence-1.jsonl",
        "record/a/evidence-000001.jsonl",
        "content/notes.txt",
        &upper,
    ] {
        folder.list_with(|list| {
            list.files.push(FileEntry {
                path: path.into(),
                sha256: "0".repeat(64),
                size: 0,
            });
            list.files.sort_by(|a, b| a.path.cmp(&b.path));
        });
        assert!(folder.fails("manifest", "manifest_invalid").contains(path));
    }
    folder.write(MANIFEST_NAME, [0xff, 0xfe, b'\n']);
    folder.fails("manifest", "manifest_invalid");

    let list = File::create(folder.path(MANIFEST_NAME)).unwrap();
    list.set_len(MAX_MANIFEST_BYTES + 1).unwrap();
    folder.fails("manifest", "manifest_too_large");
    // At the limit, the form decides.
    list.set_len(MAX_MANIFEST_BYTES).unwrap();
    folder.fails("manifest", "manifest_invalid");
    fs::remove_file(folder.path(MANIFEST_NAME)).unwrap();
    folder.fails("manifest", "manifest_unreadable");
}

#[test]
fn arguments_outside_the_folder_are_refused() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let other = Folder::sample().unwrap();
    let other_path = |name: &str| other.path(name).display().to_string();
    // An absolute path replaces the folder in `check_with`.
    for (record, content, named) in [
        (other_path("record"), "content".into(), other_path("record")),
        (
            "record".into(),
            other_path("content"),
            other_path("content"),
        ),
        (
            "recrod".into(),
            "content".into(),
            folder.path("recrod").display().to_string(),
        ),
        (
            "record".into(),
            "contnet".into(),
            folder.path("contnet").display().to_string(),
        ),
    ] {
        let detail = failed(
            folder.check_with(&record, &content, None),
            "manifest",
            "folder_mismatch",
        );
        assert!(detail.contains(&named), "{detail}");
    }
    // Another spelling of the same folder is the same folder.
    folder
        .check_with("content/../record", "record/../content", None)
        .unwrap();

    // A record that names no content, with an empty content folder, and after a copy lost it.
    let folder = Folder::written(&sample_events()[4..], &[]);
    assert_eq!(folder.check(None).unwrap().content_files, Some(0));
    fs::remove_dir(folder.path("content")).unwrap();
    folder.fails("manifest", "folder_mismatch");

    failed(
        verify_export(&folder.path("missing"), None, None),
        "chain",
        "record_io",
    );
}

#[test]
fn content_fields_follow_the_closed_list() {
    let digest = |c: &str| c.repeat(64);
    let line = |kind: &str, action: &str, inputs: Value, outputs: Value| json!({"kind": kind, "action": action, "inputs": inputs, "outputs": outputs});
    let (a, b) = (digest("a"), digest("b"));
    // Each row: the line, and its fields.
    let rows = [
        (
            line(
                "intent",
                "model_call",
                json!({"prompt_sha256": a, "input_sha256": b, "template_sha256": digest("c")}),
                json!({}),
            ),
            vec![
                ("inputs.prompt_sha256", a.as_str()),
                ("inputs.input_sha256", b.as_str()),
            ],
        ),
        (
            line(
                "model_call",
                "model_test",
                json!({"prompt_sha256": b}),
                json!({"output_sha256": a}),
            ),
            vec![("outputs.output_sha256", a.as_str())],
        ),
        (
            line("draft", "draft_add", json!({}), json!({"digest": a})),
            vec![("outputs.digest", a.as_str())],
        ),
        (
            line("approval", "check_approve", json!({"digest": a}), json!({})),
            vec![("inputs.digest", a.as_str())],
        ),
    ];
    for (line, fields) in rows {
        assert_eq!(content_fields(&line).unwrap(), fields);
        for (field, _) in &fields {
            let (part, key) = field.split_once('.').unwrap();
            for bad in [json!("ab"), json!(1), json!(a.to_uppercase()), Value::Null] {
                let mut changed = line.clone();
                changed[part][key] = bad.clone();
                if bad.is_null() && line["kind"] == "model_call" {
                    assert!(content_fields(&changed).unwrap().is_empty());
                } else {
                    let e = content_fields(&changed).unwrap_err();
                    assert!(e.contains(field), "{e}");
                }
            }
            let mut changed = line.clone();
            changed[part].as_object_mut().unwrap().remove(key);
            assert!(content_fields(&changed).is_err());
        }
    }
    for line in [
        line("approval", "fix_approve", json!({}), json!({})),
        line("intent", "apply", json!({}), json!({})),
        line(
            "withdrawal",
            "check_withdraw",
            json!({}),
            json!({"digest": a}),
        ),
        line(
            "evaluation",
            "model_evaluate",
            json!({"config_sha256": a}),
            json!({}),
        ),
    ] {
        assert!(content_fields(&line).unwrap().is_empty(), "{line}");
    }
    for name in ["v1", "mixed", "v3"] {
        let record = sample().join("..").join(name).join("record");
        for line in read_all(record).unwrap() {
            assert!(content_fields(&line).unwrap().is_empty(), "{line}");
        }
    }

    // In a folder, a bad field fails the content check, and only when content is included.
    let mut draft = event(0, Kind::Draft, None, "draft_new");
    draft.outputs = json!({"valid": true});
    let folder = Folder::written(&[draft], &[]);
    let detail = folder.fails("content", "content_field_invalid");
    assert!(detail.contains("seq 1: outputs.digest"), "{detail}");
    fs::remove_dir(folder.path("content")).unwrap();
    folder.list_again();
    folder.check(None).unwrap();
}

#[test]
fn an_empty_record_and_a_record_alone_pass() {
    let folder = Folder::written(&[], &[]);
    let list = folder.listing();
    assert_eq!(list.installation, None);
    assert_eq!(list.last_fingerprint, ZERO_FINGERPRINT);
    assert_eq!(folder.check(None).unwrap().manifest_files, Some(1));

    // Another test can rewrite the version 4 sample.
    if blessing() {
        skip::skip("EVIDENCE_BLESS=1 rewrites the version 4 sample");
        return;
    }
    let v4 = sample().join("../v4");
    let report =
        verify_export(&v4.join("record"), None, Some(&v4.join("last-fingerprint"))).unwrap();
    assert_eq!((report.manifest_files, report.content_files), (None, None));
}

/// Without a file list, only the names of the record files show that a folder is a record.
#[test]
fn a_folder_with_no_record_file_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let export = folder.path("");
    let anchor = folder.anchor();
    let refused = |path: &Path| {
        for anchor in [None, Some(anchor.as_path())] {
            let e = verify_export(path, None, anchor).unwrap_err();
            assert_eq!((e.check, e.reason), ("chain", "record_missing"));
            assert_eq!(e.fingerprint, None);
            for part in [path.to_str().unwrap(), "--content", "--manifest"] {
                assert!(e.detail.contains(part), "{}", e.detail);
            }
        }
    };
    refused(&export);
    folder.replace(RECORD_1, "09:01:00Z", "09:01:09Z");
    refused(&export);
    let empty = folder.0.join("empty");
    fs::create_dir(&empty).unwrap();
    refused(&empty);
}

/// The chain reader looks only at the record files, so the record files in the root would pass
/// whatever the folder `record` holds.
#[test]
fn an_audit_folder_with_record_files_in_its_root_fails() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    let anchor = folder.anchor();
    let copy = folder.0.join("copy");
    fs::create_dir(&copy).unwrap();
    for path in [RECORD_1, RECORD_2] {
        let name = path.strip_prefix("record/").unwrap();
        fs::copy(folder.path(path), copy.join(name)).unwrap();
        fs::copy(folder.path(path), folder.path(name)).unwrap();
    }
    folder.replace(RECORD_1, "09:01:00Z", "09:01:09Z");
    let refused = |path: &Path, name: &str| {
        let detail = failed(
            verify_export(path, None, Some(&anchor)),
            "chain",
            "record_missing",
        );
        for part in [path.to_str().unwrap(), name, "--content", "--manifest"] {
            assert!(detail.contains(part), "{detail}");
        }
    };
    refused(&folder.path(""), MANIFEST_NAME);

    // Each name alone is enough, whatever it is.
    verify_export(&copy, None, Some(&anchor)).unwrap();
    for name in [MANIFEST_NAME, "record"] {
        let entry = copy.join(name);
        fs::write(&entry, "").unwrap();
        refused(&copy, name);
        fs::remove_file(&entry).unwrap();
        symlink("nothing", &entry).unwrap();
        refused(&copy, name);
        fs::remove_file(&entry).unwrap();
    }
    fs::create_dir(copy.join("record")).unwrap();
    refused(&copy, "record");
}

#[test]
fn an_unreadable_file_or_folder_fails() {
    // The chain check reads a record file before its digest is compared.
    for (path, check, reason) in [
        ("README.txt", "manifest", "file_unreadable"),
        ("record", "manifest", "file_unreadable"),
        (RECORD_2, "chain", "record_io"),
    ] {
        let Some(folder) = Folder::sample() else {
            return;
        };
        let full = folder.path(path);
        let mode = fs::metadata(&full).unwrap().permissions();
        fs::set_permissions(&full, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads it all the same.
        let refused = File::open(&full).is_err();
        let result = folder.check(None);
        // The folder can be removed again.
        fs::set_permissions(&full, mode).unwrap();
        if refused {
            let detail = failed(result, check, reason);
            assert!(check == "chain" || detail.contains(path), "{detail}");
        } else {
            skip::skip("root reads a file or folder of any mode");
        }
    }
}

#[test]
fn a_detail_holds_no_control_characters() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    folder.write("a\u{1b}[31m\u{e9}", "");
    let detail = folder.fails("manifest", "file_unlisted");
    assert!(detail.is_ascii() && !detail.contains('\u{1b}'), "{detail}");
    assert!(detail.contains("a\\u{1b}[31m"), "{detail}");
}

#[test]
fn a_long_detail_is_cut() {
    let Some(folder) = Folder::sample() else {
        return;
    };
    // The second text is longer after its characters are escaped, and no escape is cut in two.
    for (text, end) in [
        ("x".repeat(5000), "x..."),
        ("\u{1b}".repeat(1000), "\\u{1b}..."),
    ] {
        folder.list_with(|list| list.installation = Some(text));
        let detail = folder.fails("manifest", "installation_mismatch");
        assert!((1000..=1024).contains(&detail.len()), "{}", detail.len());
        assert!(
            detail.contains(INSTALLATION) && detail.ends_with(end),
            "{detail}"
        );
    }
    folder.list_with(|list| {
        list.files.push(FileEntry {
            path: "a/".repeat(5000),
            sha256: "0".repeat(64),
            size: 0,
        });
    });
    assert!(folder.fails("manifest", "path_refused").len() <= 1024);
}
