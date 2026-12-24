//! Tests of seawall-data nuclei-templates, each on a release folder and a set file of its own in
//! a temporary folder.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use checks::nuclei::TemplateSet;
use sha2::{Digest, Sha256};

#[path = "../../cli/tests/support/skip.rs"]
mod skip;

const LOGIN: &str = "http/exposed-panels/example-login.yaml";
const DNS: &str = "dns/example-version.yaml";

/// The checksum file of the release of the tests.
const CHECKSUMS: &str = "dns/example-version.yaml:0000\n";

/// A temporary folder with a release folder that holds only its checksum file, removed at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("seawall-data-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("release")).unwrap();
        fs::create_dir_all(path.join("set")).unwrap();
        fs::write(path.join("release/templates-checksum.txt"), CHECKSUMS).unwrap();
        Self(path)
    }

    fn release(&self) -> PathBuf {
        self.0.join("release")
    }

    fn set(&self) -> PathBuf {
        self.0.join("set/templates.toml")
    }

    /// Writes a template file of the release.
    fn template(&self, path: &str, text: &str) {
        let file = self.release().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }

    /// Writes a set with these entries, in this order, and gives its text.
    fn write_set(&self, entries: &[String]) -> String {
        let text = format!("{}{}", head(), entries.concat());
        fs::write(self.set(), &text).unwrap();
        text
    }

    fn read_set(&self) -> String {
        fs::read_to_string(self.set()).unwrap()
    }

    fn run(&self) -> Output {
        run(&[&self.release(), Path::new("--set"), &self.set()])
    }

    /// The run is refused with this line, and the set is still `before`.
    fn assert_refused(&self, line: &str, before: &str) {
        let output = self.run();
        assert_eq!(stderr(&output), format!("seawall-data: {line}\n"));
        assert_eq!(output.status.code(), Some(1), "{line}");
        assert!(output.stdout.is_empty(), "{line}");
        assert_eq!(self.read_set(), before, "{line}");
        self.assert_no_temporary_file();
    }

    fn assert_no_temporary_file(&self) {
        let names: Vec<_> = fs::read_dir(self.0.join("set"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(names.is_empty(), "{names:?}");
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_seawall-data"))
        .arg("nuclei-templates")
        .args(args)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// The canonical text of a set with no entry that pins the release of the tests.
fn head() -> String {
    let mut set = TemplateSet::parse(&fs::read_to_string(committed_set()).unwrap()).unwrap();
    set.entries.clear();
    set.templates_sha256 = sha256(CHECKSUMS);
    set.render()
}

fn committed_set() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library/nuclei/templates.toml")
}

/// The canonical text of an entry.
fn entry(path: &str, sha256: &str) -> String {
    reviewed_entry(path, sha256, "")
}

fn reviewed_entry(path: &str, sha256: &str, reason: &str) -> String {
    let protocol = path.split('/').next().unwrap();
    format!(
        "\n[[template]]\npath = \"{path}\"\nsha256 = \"{sha256}\"\nprotocol = \"{protocol}\"\n\
         requests = 1\ntags = [\"panel\"]\ncheck = \"known-version\"\nversion_only = true\nflaw_trigger = false\n\
         reviewed = \"2027-01-15\"\nreviewer = \"example\"\nflaw_trigger_review = \"{reason}\"\n"
    )
}

fn sha256(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn an_empty_hash_is_filled() {
    let folder = Folder::new("fill");
    folder.template(LOGIN, "id: example-login\n");
    folder.write_set(&[entry(LOGIN, "")]);
    let output = folder.run();
    assert_eq!(stderr(&output), "");
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    let expected = head() + &entry(LOGIN, &sha256("id: example-login\n"));
    assert_eq!(folder.read_set(), expected);
    folder.assert_no_temporary_file();
}

#[test]
fn a_right_set_is_not_written_again() {
    let folder = Folder::new("check");
    folder.template(LOGIN, "id: example-login\n");
    let before = folder.write_set(&[entry(LOGIN, &sha256("id: example-login\n"))]);
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    let file = fs::File::options().write(true).open(folder.set()).unwrap();
    file.set_modified(old).unwrap();
    drop(file);
    for _ in 0..2 {
        assert_eq!(folder.run().status.code(), Some(0));
        assert_eq!(folder.read_set(), before);
        let modified = fs::metadata(folder.set()).unwrap().modified().unwrap();
        assert_eq!(modified, old);
    }
}

#[test]
fn the_set_is_written_back_in_order() {
    let folder = Folder::new("sort");
    folder.template(LOGIN, "id: example-login\n");
    folder.template(DNS, "id: example-version\n");
    let login = entry(LOGIN, &sha256("id: example-login\n"));
    let dns = entry(DNS, &sha256("id: example-version\n"));
    folder.write_set(&[login.clone(), dns.clone()]);
    assert_eq!(folder.run().status.code(), Some(0));
    assert_eq!(folder.read_set(), head() + &dns + &login);
}

#[test]
fn a_missing_file_is_refused() {
    let folder = Folder::new("missing");
    let hash = sha256("id: example-login\n");
    let before = folder.write_set(&[entry(LOGIN, &hash)]);
    let line = format!("missing: {LOGIN}");
    folder.assert_refused(&line, &before);

    // A file in the place of a folder of the path.
    let file = folder.release().join(LOGIN);
    fs::write(folder.release().join("http"), "").unwrap();
    folder.assert_refused(&line, &before);
    fs::remove_file(folder.release().join("http")).unwrap();

    fs::create_dir_all(&file).unwrap();
    folder.assert_refused(&line, &before);
    fs::remove_dir(&file).unwrap();

    fs::write(folder.0.join("real.yaml"), "id: example-login\n").unwrap();
    symlink(folder.0.join("real.yaml"), &file).unwrap();
    folder.assert_refused(&line, &before);
}

#[test]
fn a_changed_file_is_refused() {
    let folder = Folder::new("changed");
    folder.template(DNS, "id: example-version\n");
    folder.template(LOGIN, "id: example-login\n# changed\n");
    // The first entry in order has an empty hash, which stays empty.
    let entries = [entry(DNS, ""), entry(LOGIN, &sha256("id: example-login\n"))];
    let before = folder.write_set(&entries);
    folder.assert_refused(&format!("sha256_changed: {LOGIN}"), &before);
}

#[test]
fn a_file_that_needs_a_callback_server_is_refused() {
    let folder = Folder::new("interactsh");
    for text in [
        "path: \"{{BaseURL}}/?u={{interactsh-url}}\"\n",
        "InteractSH",
        "path: \"{{BaseURL}}/?u=http://oast.fun/robots.txt\"\n",
        "http://Interact.sh",
        "oast.live",
        "oast.me",
        "oast.online",
        "oast.pro",
        "oast.site",
    ] {
        folder.template(LOGIN, text);
        for hash in ["", &sha256(text)] {
            let before = folder.write_set(&[entry(LOGIN, hash)]);
            folder.assert_refused(&format!("interactsh: {LOGIN}"), &before);
        }
    }
}

#[test]
fn a_file_that_loads_a_helper_file_is_refused() {
    let folder = Folder::new("helpers");
    let text = "payloads:\n  last_version: helpers/wordpress/plugins/example.txt\n";
    folder.template(LOGIN, text);
    for hash in ["", &sha256(text)] {
        let before = folder.write_set(&[entry(LOGIN, hash)]);
        folder.assert_refused(&format!("helper_file: {LOGIN}"), &before);
    }
}

#[test]
fn another_release_is_refused() {
    let folder = Folder::new("other-release");
    folder.template(LOGIN, "id: example-login\n");
    let before = folder.write_set(&[entry(LOGIN, "")]);
    let checksums = folder.release().join("templates-checksum.txt");
    let pinned = TemplateSet::parse(&before).unwrap().templates;
    let start = format!("{}: not the release {pinned}", folder.release().display());

    fs::write(&checksums, "dns/example-version.yaml:1111\n").unwrap();
    let line = format!("{start}: templates-checksum.txt does not have the SHA-256 of the set");
    folder.assert_refused(&line, &before);

    fs::remove_file(&checksums).unwrap();
    let line = format!("{start}: templates-checksum.txt is missing");
    folder.assert_refused(&line, &before);
}

#[test]
fn a_file_that_cannot_be_read_is_refused() {
    let folder = Folder::new("unreadable");
    folder.template(LOGIN, "id: example-login\n");
    let before = folder.write_set(&[entry(LOGIN, "")]);
    let release = folder.release();
    for (path, start) in [
        (LOGIN, format!("seawall-data: {LOGIN}: ")),
        (
            "templates-checksum.txt",
            format!(
                "seawall-data: {}: templates-checksum.txt: ",
                release.display()
            ),
        ),
    ] {
        let file = release.join(path);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::read(&file).is_err();
        let output = denied.then(|| folder.run());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let Some(output) = output else {
            skip::skip("modes do not stop root");
            return;
        };
        assert_eq!(output.status.code(), Some(1), "{path}");
        assert!(stderr(&output).starts_with(&start), "{}", stderr(&output));
        assert_eq!(folder.read_set(), before, "{path}");
        folder.assert_no_temporary_file();
    }
}

#[test]
fn a_refused_set_is_not_written() {
    let folder = Folder::new("refused-set");
    folder.template(LOGIN, "id: example-login\n");
    let before = folder.write_set(&[entry(LOGIN, "").replace("\"panel\"", "\"dos\"")]);
    let set = folder.set();
    let line = format!(
        "{}: excluded_tag: `{LOGIN}` has the tag `dos`",
        set.display()
    );
    folder.assert_refused(&line, &before);

    fs::write(&set, b"version = \xff\n").unwrap();
    let output = folder.run();
    assert_eq!(output.status.code(), Some(1));
    let start = format!("seawall-data: {}: invalid utf-8", set.display());
    assert!(stderr(&output).starts_with(&start), "{}", stderr(&output));
}

#[test]
fn a_missing_set_or_release_is_refused() {
    let folder = Folder::new("inputs");
    let set = folder.set();
    let output = folder.run();
    assert_eq!(output.status.code(), Some(1));
    let start = format!("seawall-data: {}: ", set.display());
    assert!(stderr(&output).starts_with(&start), "{}", stderr(&output));
    assert!(!set.exists());

    folder.write_set(&[]);
    let output = run(&[&set, Path::new("--set"), &set]);
    assert_eq!(output.status.code(), Some(1));
    let line = format!("seawall-data: {}: not a folder\n", set.display());
    assert_eq!(stderr(&output), line);
}

#[test]
fn wrong_arguments_give_the_usage() {
    let release = std::env::temp_dir();
    let set = Path::new("--set");
    let cases: [&[&Path]; 3] = [
        &[],
        &[&release, Path::new("--bogus")],
        &[&release, set, Path::new("a"), set, Path::new("b")],
    ];
    for args in cases {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn a_write_error_leaves_the_set() {
    let folder = Folder::new("read-only");
    folder.template(LOGIN, "id: example-login\n");
    let before = folder.write_set(&[entry(LOGIN, "")]);
    let parent = folder.0.join("set");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o555)).unwrap();
    let denied = fs::write(parent.join("probe"), "").is_err();
    let output = denied.then(|| folder.run());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let Some(output) = output else {
        skip::skip("modes do not stop root");
        return;
    };
    assert_eq!(output.status.code(), Some(1));
    let start = format!("seawall-data: {}: write: ", folder.set().display());
    assert!(stderr(&output).starts_with(&start), "{}", stderr(&output));
    assert_eq!(folder.read_set(), before);
    folder.assert_no_temporary_file();
}

#[test]
fn the_default_set_is_the_one_of_the_repository() {
    let folder = Folder::new("default");
    let copy = folder.0.join("checks-library/nuclei/templates.toml");
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    fs::write(&copy, head()).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_seawall-data"))
            .args(["nuclei-templates", "release"])
            .current_dir(&folder.0)
            .output()
            .unwrap()
    };
    let output = run();
    assert_eq!(stderr(&output), "");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&copy).unwrap(), head());

    // The run above reads the copy: without it, the same run fails.
    fs::remove_file(&copy).unwrap();
    let start = "seawall-data: checks-library/nuclei/templates.toml: ";
    assert!(stderr(&run()).starts_with(start));
}

#[test]
fn an_edit_during_the_run_is_kept() {
    let folder = Folder::new("edit");
    fs::write(folder.set(), "edited").unwrap();
    let error = data_tool::replace(&folder.set(), b"first", b"new").unwrap_err();
    let line = format!("{}: changed during the run", folder.set().display());
    assert_eq!(error, line);
    assert_eq!(folder.read_set(), "edited");
    folder.assert_no_temporary_file();
}

#[test]
fn a_failure_after_the_create_removes_the_temporary_file() {
    let folder = Folder::new("target-folder");
    fs::create_dir(folder.set()).unwrap();
    let error = data_tool::replace(&folder.set(), b"first", b"new").unwrap_err();
    let start = format!("{}: write: ", folder.set().display());
    assert!(error.starts_with(&start), "{error}");
    assert!(folder.set().is_dir());
    folder.assert_no_temporary_file();
}

#[test]
fn a_set_that_the_fill_makes_too_long_is_refused() {
    let folder = Folder::new("too-long");
    let limit = 1024 * 1024;
    let reason = "a".repeat(2000);
    let mut entries = Vec::new();
    let mut size = head().len();
    for i in 0.. {
        let path = format!("http/example-{i:04}.yaml");
        let entry = reviewed_entry(&path, "", &reason);
        if size + entry.len() > limit {
            break;
        }
        size += entry.len();
        entries.push(entry);
        folder.template(&path, "id: example\n");
    }
    let before = folder.write_set(&entries);
    assert!(before.len() <= limit && before.len() + 64 * entries.len() > limit);
    TemplateSet::parse(&before).unwrap();
    let line = format!(
        "{}: after the fill: form: the set is over {limit} bytes",
        folder.set().display()
    );
    folder.assert_refused(&line, &before);
}
