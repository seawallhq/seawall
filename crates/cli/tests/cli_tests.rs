//! Runs the `seawall` binary in a temporary folder of its own. A record is written with
//! `evidence::Writer`, and a fake gateway is a `UnixListener` in a thread of the test. The test
//! user stands for both service users. The tests never touch the real paths, a real gateway or a
//! key of the user.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use evidence::{Event, Kind, State, Writer, ZERO_FINGERPRINT};
use protocol::by_hand::ByHand;
use protocol::plan_block::{Finding, PlanBlock};
use protocol::steps::StepType;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

#[path = "support/script.rs"]
mod script;
#[path = "support/skip.rs"]
mod skip;

const BIN: &str = env!("CARGO_BIN_EXE_seawall");

/// A temporary folder, removed on drop. Its name is short, so a socket path in it stays under
/// the 104-byte limit of macOS.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("cli-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // A test can leave a folder read-only.
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+rwx")
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn last_line(out: &Output) -> String {
    stdout(out).lines().last().unwrap_or_default().to_string()
}

fn json_of(out: &Output) -> Value {
    let text = stdout(out);
    assert_eq!(text.lines().count(), 1, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn id_of(flag: &str) -> String {
    let out = Command::new("id").arg(flag).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn event(n: u64) -> Event {
    Event {
        version: evidence::VERSION,
        installation: "test-installation".into(),
        time: format!("2026-12-17T00:00:0{n}Z"),
        corr: None,
        kind: Kind::Check,
        component: Some("gateway".into()),
        target: Some("web-1".into()),
        action: Some("scope_check".into()),
        inputs: json!({}),
        outputs: json!({"n": n}),
        state: Some(State::Clean),
    }
}

/// Writes three lines in two files and returns the last fingerprint.
fn write_record(dir: &Path) -> String {
    let mut writer = Writer::open(dir, 1 << 20).unwrap();
    writer.append(&event(1)).unwrap();
    writer.append(&event(2)).unwrap();
    drop(writer);
    // A size limit of one byte makes the third line rotate into a second file.
    let mut writer = Writer::open(dir, 1).unwrap();
    let fp = writer.append(&event(3)).unwrap();
    assert!(dir.join("evidence-000002.jsonl").exists());
    fp
}

fn append_line(dir: &Path, n: u64) -> String {
    Writer::open(dir, 1 << 20)
        .unwrap()
        .append(&event(n))
        .unwrap()
}

/// Edits the time of the first line, which breaks the chain at the second line.
fn break_record(dir: &Path) {
    let file = dir.join("evidence-000001.jsonl");
    let text = fs::read_to_string(&file).unwrap();
    let edited = text.replacen("2026-12-17T00:00:01Z", "2026-12-17T00:00:09Z", 1);
    assert_ne!(text, edited);
    fs::write(&file, edited).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

// ---- init ----

struct Init {
    dir: TempDir,
    user: String,
}

impl Init {
    fn new() -> Init {
        Init {
            dir: TempDir::new(),
            user: id_of("-un"),
        }
    }

    fn args<'a>(&'a self, extra: &[&'a str]) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "init".into(),
            "--etc".into(),
            self.dir.path("etc").display().to_string(),
            "--keys".into(),
            self.dir.path("keys").display().to_string(),
            "--record".into(),
            self.dir.path("record").display().to_string(),
            "--gateway-user".into(),
            self.user.clone(),
            "--executor-user".into(),
            self.user.clone(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        args
    }

    fn run(&self, extra: &[&str]) -> Output {
        Command::new(BIN).args(self.args(extra)).output().unwrap()
    }

    fn files(&self) -> Vec<PathBuf> {
        [
            "etc/installation",
            "keys/gw/read",
            "keys/exec/write",
            "keys/read.pub",
            "keys/write.pub",
        ]
        .iter()
        .map(|p| self.dir.path(p))
        .collect()
    }
}

/// A normal build is no release. This test fails when the caller exports `SEAWALL_RELEASE_TAG`,
/// because `seawall` is then built with that name.
#[test]
fn the_version_says_that_a_normal_build_is_no_release() {
    let want = format!(
        "seawall {} not a release build\n",
        env!("CARGO_PKG_VERSION")
    );
    for args in [&["--version"][..], &["-V"], &["--json", "--version"]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert_eq!(stdout(&out), want, "{args:?}");
        assert_eq!(stderr(&out), "", "{args:?}");
    }
}

#[test]
fn init_creates_the_identifier_and_the_keys() {
    let t = Init::new();
    let out = t.run(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let uid: u32 = id_of("-u").parse().unwrap();
    let gid: u32 = id_of("-g").parse().unwrap();

    let id = fs::read_to_string(t.dir.path("etc/installation")).unwrap();
    let id = id.strip_suffix('\n').unwrap();
    assert_eq!(id.len(), 36);
    assert_eq!(&id[14..15], "4");
    assert!(["8", "9", "a", "b"].contains(&&id[19..20]));
    assert_eq!(mode(&t.dir.path("etc/installation")), 0o644);

    let mut public_lines = Vec::new();
    for (folder, name, comment) in [
        ("gw", "read", "seawall-read"),
        ("exec", "write", "seawall-write"),
    ] {
        let folder = t.dir.path("keys").join(folder);
        assert_eq!(mode(&folder), 0o700);
        let meta = fs::metadata(&folder).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (uid, gid));
        let path = folder.join(name);
        assert_eq!(mode(&path), 0o600);
        let meta = fs::metadata(&path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (uid, gid));
        let key = PrivateKey::from_openssh(fs::read(&path).unwrap()).unwrap();
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
        assert!(!key.is_encrypted());
        let public = key.public_key().to_openssh().unwrap();
        assert!(public.ends_with(&format!(" {comment}")), "{public}");
        let pub_path = t.dir.path("keys").join(format!("{name}.pub"));
        assert_eq!(mode(&pub_path), 0o644);
        assert_eq!(
            fs::read_to_string(&pub_path).unwrap(),
            format!("{public}\n")
        );
        public_lines.push(public);
    }
    assert_ne!(public_lines[0], public_lines[1]);

    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            format!("installation: {id}"),
            format!("read key: {}", public_lines[0]),
            format!("write key: {}", public_lines[1]),
            format!("fingerprint: {ZERO_FINGERPRINT}"),
        ]
    );
}

#[test]
fn init_prints_the_fingerprint_of_the_record() {
    let t = Init::new();
    let fp = write_record(&t.dir.path("record"));
    let out = t.run(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(last_line(&out), format!("fingerprint: {fp}"));
}

#[test]
fn init_json_holds_no_private_key() {
    let t = Init::new();
    let out = t.run(&["--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["error"], Value::Null);
    assert_eq!(json["fingerprint"], ZERO_FINGERPRINT);
    let id = fs::read_to_string(t.dir.path("etc/installation")).unwrap();
    assert_eq!(json["installation"], id.trim_end());
    assert_eq!(
        json["read_key"],
        fs::read_to_string(t.dir.path("keys/read.pub"))
            .unwrap()
            .trim_end()
    );
    assert_eq!(
        json["write_key"],
        fs::read_to_string(t.dir.path("keys/write.pub"))
            .unwrap()
            .trim_end()
    );
    assert!(!stdout(&out).contains("PRIVATE KEY"));
}

#[test]
fn init_twice_changes_nothing() {
    let t = Init::new();
    assert!(t.run(&[]).status.success());
    let before: Vec<Vec<u8>> = t.files().iter().map(|p| fs::read(p).unwrap()).collect();
    let out = t.run(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("already_initialised"),
        "{}",
        stderr(&out)
    );
    let after: Vec<Vec<u8>> = t.files().iter().map(|p| fs::read(p).unwrap()).collect();
    assert_eq!(before, after);
}

#[test]
fn init_with_an_unknown_user_creates_nothing() {
    let t = Init::new();
    let mut args = t.args(&[]);
    let at = args.iter().position(|a| a == "--executor-user").unwrap();
    args[at + 1] = "seawall-test-no-such-user".into();
    let out = Command::new(BIN).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("unknown_user"), "{}", stderr(&out));
    for path in t.files() {
        assert!(!path.exists(), "{}", path.display());
    }
}

#[test]
fn init_rolls_back_when_a_step_fails() {
    if id_of("-u") == "0" {
        skip::skip("root writes into a read-only folder, so the failure cannot be made this way");
        return;
    }
    let t = Init::new();
    let etc = t.dir.path("etc");
    fs::create_dir(&etc).unwrap();
    fs::set_permissions(&etc, fs::Permissions::from_mode(0o500)).unwrap();
    let out = t.run(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("installation"), "{}", stderr(&out));
    for path in [
        "keys/gw",
        "keys/exec",
        "keys/read.pub",
        "keys/write.pub",
        "etc/installation",
    ] {
        assert!(!t.dir.path(path).exists(), "{path}");
    }
    fs::set_permissions(&etc, fs::Permissions::from_mode(0o755)).unwrap();
    let out = t.run(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn init_rolls_back_a_key_folder_whose_owner_step_fails() {
    if id_of("-u") == "0" {
        skip::skip("root can give a folder to any user, so the owner step cannot fail this way");
        return;
    }
    let t = Init::new();
    let mut args = t.args(&[]);
    let at = args.iter().position(|a| a == "--gateway-user").unwrap();
    args[at + 1] = "root".into();
    let out = Command::new(BIN).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("io_error"), "{}", stderr(&out));
    assert!(!t.dir.path("keys/gw").exists());
    for path in t.files() {
        assert!(!path.exists(), "{}", path.display());
    }
    let out = t.run(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn init_with_a_broken_record_still_installs() {
    let t = Init::new();
    let record = t.dir.path("record");
    write_record(&record);
    break_record(&record);
    let out = t.run(&[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(last_line(&out), "fingerprint: unknown");
    for path in t.files() {
        assert!(path.exists(), "{}", path.display());
    }

    let t = Init::new();
    let record = t.dir.path("record");
    write_record(&record);
    break_record(&record);
    let out = t.run(&["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["fingerprint"], Value::Null);
}

/// Runs of `init` at the same time leave one whole installation, or nothing that stops the next
/// one: no run writes in a key folder that another run made.
#[test]
fn init_runs_at_the_same_time_leave_one_installation_or_none() {
    for _ in 0..20 {
        let t = Init::new();
        let children: Vec<Child> = (0..6).map(|_| spawn(&t.args(&[]))).collect();
        let done = successes(children);
        let exist = t.files().iter().filter(|p| p.exists()).count();
        let next = t.run(&[]);
        if done == 1 {
            assert_eq!(exist, 5);
            assert_eq!(next.status.code(), Some(1));
            assert!(stderr(&next).contains("already_initialised"));
        } else {
            assert_eq!((done, exist), (0, 0));
            assert!(next.status.success(), "{}", stderr(&next));
        }
    }
}

// ---- probe key ----

/// Starts `seawall` and does not wait for it.
fn spawn(args: &[String]) -> Child {
    Command::new(BIN)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Waits for each process and counts those that exit 0.
fn successes(children: Vec<Child>) -> usize {
    let ends = children.into_iter().map(|c| c.wait_with_output().unwrap());
    ends.filter(|out| out.status.success()).count()
}

const PROBE_FILES: [&str; 2] = ["keys/gw/probe", "keys/probe.pub"];

impl Init {
    /// An installation that `seawall init` made.
    fn installed() -> Init {
        let t = Init::new();
        let out = t.run(&[]);
        assert!(out.status.success(), "{}", stderr(&out));
        t
    }

    fn probe_args(&self, user: &str, extra: &[&str]) -> Vec<String> {
        let [etc, keys] = ["etc", "keys"].map(|p| self.dir.path(p).display().to_string());
        let mut args = vec!["probe", "key", "--etc", &etc, "--keys", &keys];
        args.extend(["--gateway-user", user]);
        args.extend(extra);
        args.iter().map(|s| s.to_string()).collect()
    }

    fn probe(&self, extra: &[&str]) -> Output {
        let args = self.probe_args(&self.user, extra);
        Command::new(BIN).args(args).output().unwrap()
    }

    /// Runs `probe key`, which must refuse with `error`. Returns its message.
    fn probe_refused(&self, error: &str) -> String {
        let out = self.probe(&[]);
        assert_refused(&out, error);
        stderr(&out)
    }

    /// The bytes of the files that `init` made.
    fn bytes(&self) -> Vec<Vec<u8>> {
        self.files().iter().map(|p| fs::read(p).unwrap()).collect()
    }

    fn set_mode(&self, path: &str, mode: u32) {
        fs::set_permissions(self.dir.path(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Neither file of the probe key exists, not even as a link.
    fn assert_no_probe_key(&self) {
        for path in PROBE_FILES {
            assert!(missing(&self.dir.path(path)), "{path}");
        }
    }
}

fn missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound)
}

fn assert_refused(out: &Output, error: &str) {
    assert_eq!(out.status.code(), Some(1));
    let start = format!("seawall: {error}: ");
    assert!(stderr(out).starts_with(&start), "{}", stderr(out));
    assert_eq!(stdout(out), "fingerprint: unknown\n");
}

/// The private key at `keys/gw/probe`, which must match `keys/probe.pub`.
fn probe_pair(t: &Init) -> PrivateKey {
    let [private, public] = PROBE_FILES.map(|p| t.dir.path(p));
    let key = PrivateKey::from_openssh(fs::read(private).unwrap()).unwrap();
    let line = key.public_key().to_openssh().unwrap();
    assert_eq!(fs::read_to_string(public).unwrap(), format!("{line}\n"));
    key
}

#[test]
fn probe_key_makes_the_pair_on_an_installation() {
    let t = Init::installed();
    let before = t.bytes();
    let out = t.probe(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let [private, public] = PROBE_FILES.map(|p| t.dir.path(p));
    assert_eq!(
        stdout(&out),
        format!(
            "probe_key: {}\npublic_key: {}\nfingerprint: unknown\n",
            private.display(),
            public.display()
        )
    );
    assert_eq!(stderr(&out), "");
    let uid: u32 = id_of("-u").parse().unwrap();
    let gid: u32 = id_of("-g").parse().unwrap();
    for (path, bits) in [(&private, 0o600), (&public, 0o644)] {
        assert_eq!(mode(path), bits, "{}", path.display());
        let meta = fs::metadata(path).unwrap();
        assert_eq!(meta.uid(), uid);
    }
    assert_eq!(fs::metadata(&private).unwrap().gid(), gid);
    let key = probe_pair(&t);
    assert_eq!(key.algorithm(), Algorithm::Ed25519);
    assert!(!key.is_encrypted());
    let line = fs::read_to_string(&public).unwrap();
    assert!(line.ends_with(" seawall-probe\n"), "{line}");
    let read = PrivateKey::from_openssh(fs::read(t.dir.path("keys/gw/read")).unwrap()).unwrap();
    assert_ne!(key.public_key().key_data(), read.public_key().key_data());
    assert_eq!(mode(&t.dir.path("keys/gw")), 0o700);
    assert_eq!(t.bytes(), before);

    let t = Init::installed();
    let out = t.probe(&["--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let [private, public] = PROBE_FILES.map(|p| t.dir.path(p).display().to_string());
    assert_eq!(
        json_of(&out),
        json!({
            "ok": true,
            "error": null,
            "detail": null,
            "probe_key": private,
            "public_key": public,
            "fingerprint": null,
        })
    );
    assert!(!stdout(&out).contains("PRIVATE KEY"));
}

#[test]
fn probe_key_twice_changes_nothing() {
    let t = Init::installed();
    assert!(t.probe(&[]).status.success());
    let read = || PROBE_FILES.map(|p| fs::read(t.dir.path(p)).unwrap());
    let before = read();
    t.probe_refused("already_exists");
    assert_eq!(read(), before);
    let out = t.probe(&["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "already_exists");
    let detail = json["detail"].as_str().unwrap();
    assert!(detail.contains("keys/gw/probe exists"), "{detail}");
    assert_eq!(read(), before);
}

/// The state after a run that was killed: one file alone. The command keeps it, and works after a
/// person removed it.
#[test]
fn probe_key_refuses_when_one_file_exists() {
    for (there, other) in [
        (PROBE_FILES[0], PROBE_FILES[1]),
        (PROBE_FILES[1], PROBE_FILES[0]),
    ] {
        let t = Init::installed();
        fs::write(t.dir.path(there), "older\n").unwrap();
        t.probe_refused("already_exists");
        assert_eq!(fs::read_to_string(t.dir.path(there)).unwrap(), "older\n");
        assert!(missing(&t.dir.path(other)), "{other}");
        fs::remove_file(t.dir.path(there)).unwrap();
        let out = t.probe(&[]);
        assert!(out.status.success(), "{}", stderr(&out));
        probe_pair(&t);
    }

    let t = Init::installed();
    let link = t.dir.path(PROBE_FILES[1]);
    symlink(t.dir.path("nowhere"), &link).unwrap();
    t.probe_refused("already_exists");
    assert_eq!(fs::read_link(&link).unwrap(), t.dir.path("nowhere"));
    assert!(missing(&t.dir.path("nowhere")));
    assert!(missing(&t.dir.path(PROBE_FILES[0])));
}

#[test]
fn probe_key_without_an_installation_creates_nothing() {
    let t = Init::new();
    let refused = |path: &str| {
        let text = t.probe_refused("not_initialised");
        let path = t.dir.path(path).display().to_string();
        assert!(text.contains(&format!("{path} is ")), "{text}");
    };
    refused("etc/installation");
    assert!(missing(&t.dir.path("keys")));

    fs::create_dir(t.dir.path("etc")).unwrap();
    fs::write(t.dir.path("etc/installation"), "id\n").unwrap();
    refused("keys/gw");
    assert!(missing(&t.dir.path("keys")));
    fs::create_dir(t.dir.path("keys")).unwrap();
    refused("keys/gw");
    fs::write(t.dir.path("keys/gw"), "a file\n").unwrap();
    refused("keys/gw");
    assert_eq!(
        fs::read_to_string(t.dir.path("keys/gw")).unwrap(),
        "a file\n"
    );
    fs::remove_file(t.dir.path("keys/gw")).unwrap();
    fs::create_dir(t.dir.path("elsewhere")).unwrap();
    symlink(t.dir.path("elsewhere"), t.dir.path("keys/gw")).unwrap();
    refused("keys/gw");
    assert_eq!(fs::read_dir(t.dir.path("elsewhere")).unwrap().count(), 0);
    assert!(missing(&t.dir.path(PROBE_FILES[1])));
}

/// `init` writes the file `installation` last. Without it, `init` is still running or was killed.
#[test]
fn probe_key_before_init_has_finished_creates_nothing() {
    let t = Init::installed();
    let before = t.bytes();
    let [mark, aside] = ["etc/installation", "aside"].map(|p| t.dir.path(p));
    fs::rename(&mark, &aside).unwrap();
    let text = t.probe_refused("not_initialised");
    assert!(text.contains("etc/installation is missing"), "{text}");
    t.assert_no_probe_key();
    assert!(missing(&mark));
    fs::rename(&aside, &mark).unwrap();
    assert_eq!(t.bytes(), before);
    let out = t.probe(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    probe_pair(&t);
}

#[test]
fn probe_key_with_an_unknown_user_creates_nothing() {
    let t = Init::installed();
    let args = t.probe_args("seawall-test-no-such-user", &[]);
    let out = Command::new(BIN).args(args).output().unwrap();
    assert_refused(&out, "unknown_user");
    t.assert_no_probe_key();
}

#[test]
fn probe_key_rolls_back_when_the_second_file_fails() {
    if id_of("-u") == "0" {
        // Root writes into a read-only folder, so the failure cannot be made this way.
        return;
    }
    let t = Init::installed();
    let before = t.bytes();
    t.set_mode("keys", 0o500);
    let out = t.probe(&[]);
    assert_refused(&out, "io_error");
    // The second file failed, so the first one was there.
    assert!(stderr(&out).contains("probe.pub"), "{}", stderr(&out));
    t.assert_no_probe_key();
    assert_eq!(t.bytes(), before);
    assert_eq!(mode(&t.dir.path("keys/gw")), 0o700);
    t.set_mode("keys", 0o755);
    let out = t.probe(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    probe_pair(&t);
}

/// The gateway could not read a key of another user than the owner of its folder.
#[test]
fn probe_key_for_a_user_that_does_not_own_the_folder_creates_nothing() {
    if id_of("-u") == "0" {
        // Root owns the folder here, so it is the right user.
        return;
    }
    let t = Init::installed();
    let before = t.bytes();
    let args = t.probe_args("root", &[]);
    let out = Command::new(BIN).args(args).output().unwrap();
    assert_refused(&out, "wrong_user");
    let folder = t.dir.path("keys/gw").display().to_string();
    for part in [folder.as_str(), "--gateway-user"] {
        assert!(stderr(&out).contains(part), "{}", stderr(&out));
    }
    t.assert_no_probe_key();
    assert_eq!(t.bytes(), before);
    let out = t.probe(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    probe_pair(&t);
}

#[test]
fn probe_key_runs_at_the_same_time_make_one_pair() {
    let t = Init::installed();
    let args = t.probe_args(&t.user, &[]);
    let children: Vec<Child> = (0..4).map(|_| spawn(&args)).collect();
    assert_eq!(successes(children), 1);
    probe_pair(&t);
}

#[test]
fn probe_key_that_cannot_look_writes_nothing() {
    if id_of("-u") == "0" {
        // Root looks into every folder.
        return;
    }
    let t = Init::installed();
    for (path, bits) in [("keys/gw", 0o700), ("etc", 0o755)] {
        t.set_mode(path, 0o000);
        t.probe_refused("io_error");
        t.set_mode(path, bits);
        t.assert_no_probe_key();
    }
}

// ---- target setup ----

/// A wrong name would give a server the key of a target that nobody checks, and a replaced file would
/// lose what a person made. The keys of the services are closed to the caller, as for a normal account.
#[test]
fn an_existing_file_stays() {
    let t = Init::installed();
    let scope = t.dir.path("scope.toml");
    let host_key = fs::read_to_string(t.dir.path("keys/write.pub")).unwrap();
    let block = format!(
        "[[target]]\nname = \"web-1\"\nhost = \"203.0.113.10\"\nhost_key = \"{}\"\n",
        host_key.trim_end()
    );
    fs::write(&scope, block).unwrap();
    for folder in ["keys/gw", "keys/exec"] {
        t.set_mode(folder, 0o000);
    }
    let setup = |name: &str| {
        let [scope, keys, out] =
            ["scope.toml", "keys", ""].map(|p| t.dir.path(p).display().to_string());
        let options = ["--scope", &scope, "--keys", &keys, "--out", &out];
        run(&[&["target", "setup", name], &options[..]].concat())
    };
    assert_refused(&setup("web-2"), "unknown_target");
    assert!(missing(&t.dir.path("web-2.setup")));

    let out = setup("web-1");
    assert!(out.status.success(), "{}", stderr(&out));
    let path = t.dir.path("web-1.setup");
    let bytes = fs::read(&path).unwrap();
    let file = protocol::setup_file::SetupFile::parse(&bytes).unwrap();
    assert_eq!((file.target(), mode(&path)), ("web-1", 0o644));
    assert!(
        stdout(&out).contains(file.fingerprint()),
        "{}",
        stdout(&out)
    );
    let line = fs::read_to_string(t.dir.path("keys/read.pub")).unwrap();
    // The line of step 5 of helper/install.md, whose key has the comment of init.
    assert!(
        file.authorized_key()
            .ends_with(&format!("\" {}", line.trim_end()))
    );

    fs::write(&path, "mine").unwrap();
    assert_refused(&setup("web-1"), "already_exists");
    assert_eq!(fs::read(&path).unwrap(), b"mine");
}

// ---- scope check ----

const FP: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const FP2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// How long a fake gateway waits for the command. Without a limit, a command that sends nothing
/// would hang the tests.
const PATIENCE: Duration = Duration::from_secs(60);

/// The next connection, which must come within [`PATIENCE`], and so must each read of it.
fn accept(listener: &UnixListener) -> UnixStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // macOS gives the stream the mode of the listener.
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(PATIENCE)).unwrap();
                return stream;
            }
            Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error}"),
        }
        assert!(start.elapsed() < PATIENCE, "the command did not connect");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A fake gateway that takes one connection, saves the request line and answers `response`.
fn fake_gateway(socket: &Path, response: String) -> JoinHandle<String> {
    let listener = UnixListener::bind(socket).unwrap();
    thread::spawn(move || {
        let stream = accept(&listener);
        let mut reader = BufReader::new(&stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        (&stream)
            .write_all(format!("{response}\n").as_bytes())
            .unwrap();
        request
    })
}

fn scope_check(response: String, extra: &[&str]) -> (Output, String) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = fake_gateway(&socket, response);
    let mut args = vec!["scope", "check", "--socket", socket.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = run(&args);
    (out, gateway.join().unwrap())
}

fn clean_target(name: &str) -> String {
    format!(r#"{{"target":"{name}","state":"clean","reason":null,"fingerprint":"{FP}"}}"#)
}

#[test]
fn scope_check_all_clean() {
    let response = format!(
        r#"{{"ok":true,"targets":[{},{}],"fingerprint":"{FP2}"}}"#,
        clean_target("web-1"),
        clean_target("db-1")
    );
    let (out, request) = scope_check(response, &[]);
    assert_eq!(request, "{\"op\":\"scope_check\"}\n");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("web-1 clean\ndb-1 clean\nfingerprint: {FP2}\n")
    );
}

#[test]
fn scope_check_one_target() {
    let response = format!(
        r#"{{"ok":true,"targets":[{}],"fingerprint":"{FP}"}}"#,
        clean_target("web-1")
    );
    let (out, request) = scope_check(response, &["web-1"]);
    assert_eq!(request, "{\"op\":\"scope_check\",\"target\":\"web-1\"}\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn scope_check_refused_target() {
    let response = format!(
        r#"{{"ok":true,"targets":[{},{{"target":"db-1","state":"refused","reason":"host_key_mismatch","fingerprint":"{FP2}"}}],"fingerprint":"{FP2}"}}"#,
        clean_target("web-1")
    );
    let (out, _) = scope_check(response, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("db-1 refused host_key_mismatch\n"));
    assert_eq!(last_line(&out), format!("fingerprint: {FP2}"));
}

#[test]
fn scope_check_not_in_scope() {
    let response = format!(r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#);
    let (out, _) = scope_check(response, &["web-9"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not_in_scope"), "{}", stderr(&out));
    assert_eq!(last_line(&out), format!("fingerprint: {FP}"));
}

#[test]
fn scope_check_record_failed() {
    let (out, _) = scope_check(r#"{"ok":false,"error":"record_failed"}"#.into(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("record_failed"));
    assert_eq!(last_line(&out), "fingerprint: unknown");

    let (out, _) = scope_check(
        r#"{"ok":false,"error":"record_failed"}"#.into(),
        &["--json"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        "{\"detail\":null,\"error\":\"record_failed\",\"fingerprint\":null,\"ok\":false}\n"
    );
    assert_eq!(stderr(&out), "");
}

#[test]
fn scope_check_json_is_the_response() {
    let response = format!(
        r#"{{"ok":true,"targets":[{}],"fingerprint":"{FP}"}}"#,
        clean_target("web-1")
    );
    let (out, _) = scope_check(response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["error"] = Value::Null;
    expected["detail"] = Value::Null;
    assert_eq!(json_of(&out), expected);
}

#[test]
fn scope_check_lists_a_missing_and_a_revoked_key() {
    let revoked = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
    let response = format!(
        r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"approver_keys":{{"missing":["alice"],"revoked":["{revoked}"],"invalid":null,"error":null,"detail":null}},"fingerprint":"{FP}"}},{}],"fingerprint":"{FP2}"}}"#,
        clean_target("db-1")
    );
    let (out, _) = scope_check(response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 clean\nweb-1 key_missing alice\nweb-1 key_revoked {revoked}\ndb-1 clean\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(stderr(&out), "");

    let (out, _) = scope_check(response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["error"] = Value::Null;
    expected["detail"] = Value::Null;
    assert_eq!(json_of(&out), expected);
}

#[test]
fn scope_check_with_no_gateway() {
    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    let out = run(&["scope", "check", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("gateway_unreachable"),
        "{}",
        stderr(&out)
    );
    assert_eq!(last_line(&out), "fingerprint: unknown");

    let out = run(&[
        "--json",
        "scope",
        "check",
        "--socket",
        socket.to_str().unwrap(),
    ]);
    let json = json_of(&out);
    assert_eq!(json["error"], "gateway_unreachable");
    assert_eq!(json["fingerprint"], Value::Null);
    assert!(json["detail"].is_string());
}

#[test]
fn scope_check_bad_response() {
    let (out, _) = scope_check("not json".into(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("bad_response"), "{}", stderr(&out));
    assert_eq!(last_line(&out), "fingerprint: unknown");
}

// ---- check and status of a run ----

const RUN: &str = "r0123456789abcdef";

/// The answer to `check`: the run started for these targets.
fn started(targets: Value) -> String {
    json!({"ok": true, "corr": RUN, "targets": targets, "fingerprint": FP}).to_string()
}

/// A target of an answer to `status` of a run, with the counts of clean, finding, check_failed,
/// not_checked and refused.
fn run_target(name: &str, profile: &str, progress: &str, counts: [u64; 5], gate: Value) -> Value {
    json!({
        "target": name,
        "profile": profile,
        "progress": progress,
        "counts": {
            "clean": counts[0],
            "finding": counts[1],
            "check_failed": counts[2],
            "not_checked": counts[3],
            "refused": counts[4],
        },
        "gate": gate,
    })
}

/// A target on a release that only the release check covers: its finding and its target line.
fn old_release_target() -> Value {
    let mut target = run_target("old-1", "baseline", "done", [0, 1, 0, 1, 0], Value::Null);
    target["no_checks"] = json!({"state": "not_checked", "reason": "no_checks_for_distribution"});
    target
}

fn run_status(state: &str, exit: u8, targets: Vec<Value>) -> String {
    json!({"ok": true, "corr": RUN, "state": state, "exit": exit, "targets": targets, "fingerprint": FP2})
        .to_string()
}

/// The answer to `status` of the run with a page of the results of one target: `item` is the
/// target in `targets`, and `next` the index of the line after the page.
fn page(state: &str, item: &Value, lines: &[Value], from: usize, next: Option<usize>) -> Value {
    json!({
        "ok": true, "corr": RUN, "state": state, "exit": 1, "targets": [item],
        "target": item["target"], "lines": lines, "from": from, "next": next,
        "fingerprint": FP2,
    })
}

/// The target of these lines in an answer to `status` of the run.
fn target_of(target: &str, profile: &str, lines: &[Value]) -> Value {
    let count = |state: &str| lines.iter().filter(|l| l["state"] == state).count() as u64;
    let counts = ["clean", "finding", "check_failed", "not_checked", "refused"].map(count);
    run_target(target, profile, "done", counts, Value::Null)
}

/// The answer to `status` of the run with all results of one target on one page.
fn run_results(target: &str, lines: Vec<Value>) -> String {
    let item = target_of(target, "baseline", &lines);
    page("complete", &item, &lines, 0, None).to_string()
}

/// The fingerprint of the entry of this check on this target. No two lines of a record have the
/// same one.
fn entry_fp(target: &str, check: Option<&str>) -> String {
    let hash = Sha256::digest(format!("{target} {check:?}"));
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn check_entry(target: &str, check: Option<&str>, state: &str, reason: Option<&str>) -> Value {
    json!({
        "target": target,
        "check": check,
        "state": state,
        "reason": reason,
        "items": [],
        "results": [],
        "fingerprint": entry_fp(target, check),
    })
}

/// Runs `seawall check` against a fake gateway that answers one connection with each response,
/// and returns the output and the requests.
fn check(responses: Vec<String>, extra: &[&str]) -> (Output, Vec<Value>) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = Gateway::start(&socket, responses);
    let mut args = vec!["check", "--socket", socket.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = run(&args);
    (out, gateway.requests())
}

fn status_request(results: Option<&str>) -> Value {
    match results {
        Some(target) => {
            json!({"op": "status", "corr": RUN, "results": true, "target": target, "from": 0})
        }
        None => json!({"op": "status", "corr": RUN}),
    }
}

/// A complete run of web-1 with two clean checks.
fn clean_run() -> Vec<String> {
    vec![
        started(json!([{"target": "web-1", "profile": "baseline"}])),
        run_status(
            "complete",
            0,
            vec![run_target(
                "web-1",
                "baseline",
                "done",
                [2, 0, 0, 0, 0],
                Value::Null,
            )],
        ),
        run_results(
            "web-1",
            vec![
                check_entry("web-1", Some("open-port"), "clean", None),
                check_entry("web-1", Some("ssh-password-login"), "clean", None),
            ],
        ),
    ]
}

#[test]
fn check_of_a_run_complete_at_the_first_status() {
    let (out, requests) = check(clean_run(), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        requests,
        [
            json!({"op": "check"}),
            status_request(None),
            status_request(Some("web-1")),
        ]
    );
    assert_eq!(
        stdout(&out),
        format!(
            "run: {RUN}\nweb-1 baseline clean=2 finding=0 check_failed=0 not_checked=0\nweb-1 open-port clean\nweb-1 ssh-password-login clean\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(stderr(&out), "");

    let (out, _) = check(clean_run(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["error"], Value::Null);
    assert_eq!(json["detail"], Value::Null);
    assert_eq!(json["corr"], RUN);
    assert_eq!(json["state"], "complete");
    assert_eq!(json["exit"], 0);
    assert_eq!(json["targets"][0]["counts"]["clean"], 2);
    assert_eq!(json["lines"][1]["check"], "ssh-password-login");
    assert_eq!(
        json["lines"][1]["fingerprint"],
        entry_fp("web-1", Some("ssh-password-login"))
    );
    assert_eq!(json["fingerprint"], FP2);
}

#[test]
fn check_follows_a_running_run_until_it_ends() {
    let gate = json!({"state": "refused", "reason": "host_key_mismatch"});
    let responses = vec![
        started(json!([
            {"target": "web-1", "profile": "baseline"},
            {"target": "db-1", "profile": "strict"},
            {"target": "app-1", "profile": "baseline"},
        ])),
        run_status(
            "running",
            1,
            vec![
                run_target("web-1", "baseline", "done", [1, 1, 0, 0, 0], Value::Null),
                run_target("db-1", "strict", "checking", [0; 5], Value::Null),
                run_target("app-1", "baseline", "waiting", [0; 5], Value::Null),
            ],
        ),
        run_status(
            "complete",
            1,
            vec![
                run_target("web-1", "baseline", "done", [1, 1, 0, 0, 0], Value::Null),
                run_target("db-1", "strict", "done", [0, 0, 0, 0, 1], gate),
                run_target("app-1", "baseline", "done", [0, 0, 0, 1, 0], Value::Null),
            ],
        ),
        run_results(
            "web-1",
            vec![
                check_entry("web-1", Some("open-port"), "clean", None),
                check_entry("web-1", Some("ssh-password-login"), "finding", None),
            ],
        ),
        run_results(
            "db-1",
            vec![check_entry(
                "db-1",
                None,
                "refused",
                Some("host_key_mismatch"),
            )],
        ),
        run_results(
            "app-1",
            vec![check_entry(
                "app-1",
                None,
                "not_checked",
                Some("no_checks_for_distribution"),
            )],
        ),
    ];
    let (out, requests) = check(responses, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(requests.len(), 6);
    assert_eq!(requests[1], status_request(None));
    assert_eq!(requests[2], status_request(None));
    assert_eq!(requests[4], status_request(Some("db-1")));
    assert_eq!(
        stdout(&out),
        format!(
            "run: {RUN}\n\
             web-1 baseline clean=1 finding=1 check_failed=0 not_checked=0\n\
             db-1 strict refused host_key_mismatch\n\
             app-1 baseline clean=0 finding=0 check_failed=0 not_checked=1\n\
             web-1 open-port clean\n\
             web-1 ssh-password-login finding\n\
             db-1 - refused host_key_mismatch\n\
             app-1 - not_checked no_checks_for_distribution\n\
             fingerprint: {FP2}\n"
        )
    );
    assert_eq!(stderr(&out), "");
}

#[test]
fn check_and_status_print_why_the_other_checks_did_not_run() {
    let mut with_field = old_release_target();
    // An older gateway sends no `no_checks`: the count and the exit still show it.
    let mut without_field = with_field.clone();
    with_field["checks_without_rule"] = json!(256);
    without_field.as_object_mut().unwrap().remove("no_checks");
    let counts = "old-1 baseline clean=0 finding=1 check_failed=0 not_checked=1";
    for (target, text) in [
        (
            with_field,
            format!(
                "{counts} no_checks_for_distribution\n\
                 old-1 256 checks of the library have no rule for this release"
            ),
        ),
        (without_field, counts.to_string()),
    ] {
        let status = run_status("complete", 1, vec![target]);
        let (out, _) = check(
            vec![
                started(json!([{"target": "old-1", "profile": "baseline"}])),
                status.clone(),
                run_results(
                    "old-1",
                    vec![
                        check_entry(
                            "old-1",
                            None,
                            "not_checked",
                            Some("no_checks_for_distribution"),
                        ),
                        check_entry("old-1", Some("boot-os-supported"), "finding", None),
                    ],
                ),
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "run: {RUN}\n{text}\n\
                 old-1 - not_checked no_checks_for_distribution\n\
                 old-1 boot-os-supported finding\nfingerprint: {FP2}\n"
            )
        );
        let (out, _) = status_run(status, &[]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!("run {RUN} complete\n{text}\nfingerprint: {FP2}\n")
        );
    }
}

#[test]
fn check_sends_the_target_and_the_profile() {
    let (out, requests) = check(clean_run(), &["--target", "web-1", "--profile", "strict"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        requests[0],
        json!({"op": "check", "target": "web-1", "profile": "strict"})
    );
}

#[test]
fn check_of_a_stopped_run() {
    let responses = vec![
        started(json!([
            {"target": "web-1", "profile": "baseline"},
            {"target": "web-2", "profile": "baseline"},
        ])),
        run_status(
            "stopped",
            1,
            vec![
                run_target("web-1", "baseline", "done", [2, 0, 0, 0, 0], Value::Null),
                run_target("web-2", "baseline", "not_run", [0; 5], Value::Null),
            ],
        ),
        run_results(
            "web-1",
            vec![
                check_entry("web-1", Some("open-port"), "clean", None),
                check_entry("web-1", Some("ssh-password-login"), "clean", None),
            ],
        ),
    ];
    let (out, requests) = check(responses.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(requests.len(), 3);
    assert_eq!(stderr(&out), format!("seawall: the run {RUN} is stopped\n"));
    assert!(
        stdout(&out).contains("\nweb-2 baseline not_run\n"),
        "{}",
        stdout(&out)
    );
    let (out, _) = check(responses, &["--json"]);
    let json = json_of(&out);
    assert_eq!(json["state"], "stopped");
    assert_eq!(json["exit"], 1);
    assert_eq!(json["lines"].as_array().unwrap().len(), 2);
}

/// The lines of the target that an interrupted run was cut off in are printed too.
#[test]
fn check_of_an_interrupted_run_prints_the_lines_of_a_partial_target() {
    let responses = vec![
        started(json!([
            {"target": "web-1", "profile": "baseline"},
            {"target": "web-2", "profile": "baseline"},
        ])),
        run_status(
            "interrupted",
            1,
            vec![
                run_target("web-1", "baseline", "partial", [0, 1, 0, 0, 0], Value::Null),
                run_target("web-2", "baseline", "not_run", [0; 5], Value::Null),
            ],
        ),
        run_results(
            "web-1",
            vec![check_entry("web-1", Some("open-port"), "finding", None)],
        ),
    ];
    let (out, requests) = check(responses, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(requests.len(), 3);
    assert_eq!(
        stdout(&out),
        format!(
            "run: {RUN}\n\
             web-1 baseline partial clean=0 finding=1 check_failed=0 not_checked=0\n\
             web-2 baseline not_run\n\
             web-1 open-port finding\n\
             fingerprint: {FP2}\n"
        )
    );
    assert_eq!(
        stderr(&out),
        format!("seawall: the run {RUN} is interrupted\n")
    );
}

#[test]
fn check_refused() {
    let response = format!(r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#);
    let (out, requests) = check(vec![response.clone()], &["--target", "web-9"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(requests.len(), 1);
    assert_eq!(stderr(&out), "seawall: check refused: not_in_scope\n");
    assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));

    let (out, _) = check(vec![response], &["--json", "--target", "web-9"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "not_in_scope");
    assert_eq!(json["detail"], Value::Null);
    assert_eq!(json["fingerprint"], FP);

    let failed = r#"{"ok":false,"error":"record_failed"}"#.to_string();
    let (out, _) = check(vec![failed.clone()], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(last_line(&out), "fingerprint: unknown");
    let (out, _) = check(vec![failed], &["--json"]);
    assert_eq!(json_of(&out)["fingerprint"], Value::Null);
}

#[test]
fn check_during_another_run_names_it() {
    let response =
        format!(r#"{{"ok":false,"error":"run_in_progress","corr":"{RUN}","fingerprint":"{FP}"}}"#);
    let (out, _) = check(vec![response.clone()], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        format!(
            "seawall: check refused: run_in_progress: the run {RUN} is going. seawall status --run {RUN} follows it\n"
        )
    );
    let (out, _) = check(vec![response], &["--json"]);
    let json = json_of(&out);
    assert_eq!(json["error"], "run_in_progress");
    assert_eq!(json["corr"], RUN);
}

#[test]
fn check_with_no_gateway() {
    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    let out = run(&["check", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("gateway_unreachable"),
        "{}",
        stderr(&out)
    );
    assert_eq!(last_line(&out), "fingerprint: unknown");

    let out = run(&["check", "--json", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "gateway_unreachable");
    assert_eq!(json["fingerprint"], Value::Null);
}

/// The gateway answers `check` and then goes: the command names the run to follow again.
#[test]
fn check_that_loses_the_gateway_names_the_run() {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = fake_gateway(
        &socket,
        started(json!([{"target": "web-1", "profile": "baseline"}])),
    );
    let out = run(&["check", "--socket", socket.to_str().unwrap()]);
    gateway.join().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), format!("run: {RUN}\nfingerprint: unknown\n"));
    let text = stderr(&out);
    assert!(text.starts_with("seawall: gateway_unreachable: "), "{text}");
    assert!(
        text.ends_with(&format!(
            "The run can still be going: seawall status --run {RUN} follows it\n"
        )),
        "{text}"
    );
}

#[test]
fn check_bad_response() {
    let (out, _) = check(vec![r#"{"ok":true,"targets":[]}"#.into()], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("bad_response"), "{}", stderr(&out));
    assert_eq!(last_line(&out), "fingerprint: unknown");

    let (out, _) = check(vec!["not json".into()], &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "bad_response");
    assert_eq!(json["fingerprint"], Value::Null);

    // A status of the run that is not in its form.
    let responses = vec![
        started(json!([{"target": "web-1", "profile": "baseline"}])),
        json!({"ok": true, "corr": RUN, "state": "complete", "exit": 7, "targets": [], "fingerprint": FP2}).to_string(),
    ];
    let (out, _) = check(responses, &["--json"]);
    let json = json_of(&out);
    assert_eq!(json["error"], "bad_response");
    assert_eq!(json["corr"], RUN);
}

/// The results of one target over the 1 MiB of a `status` without results still fit.
#[test]
fn check_takes_results_over_one_mib() {
    let detail = "x".repeat(64 * 1024);
    let lines: Vec<Value> = (0..20)
        .map(|n| {
            let mut entry = check_entry("web-1", Some(&format!("check-{n}")), "clean", None);
            entry["results"] = json!([{"argument": null, "value": null, "detail": detail}]);
            entry
        })
        .collect();
    let results = run_results("web-1", lines);
    assert!(results.len() > 1024 * 1024);
    let responses = vec![
        started(json!([{"target": "web-1", "profile": "baseline"}])),
        run_status(
            "complete",
            0,
            vec![run_target(
                "web-1",
                "baseline",
                "done",
                [20, 0, 0, 0, 0],
                Value::Null,
            )],
        ),
        results,
    ];
    let (out, _) = check(responses, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out).lines().count(), 23);
    assert_eq!(last_line(&out), format!("fingerprint: {FP2}"));
}

/// Runs `seawall status --run` against a fake gateway with one response.
fn status_run(response: String, extra: &[&str]) -> (Output, Vec<Value>) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = Gateway::start(&socket, vec![response]);
    let mut args = vec!["status", "--run", RUN, "--socket", socket.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = run(&args);
    (out, gateway.requests())
}

#[test]
fn status_of_a_run() {
    let response = run_status(
        "running",
        1,
        vec![
            run_target("web-1", "baseline", "done", [3, 1, 0, 0, 0], Value::Null),
            run_target("db-1", "strict", "checking", [0; 5], Value::Null),
        ],
    );
    let (out, requests) = status_run(response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(requests, [status_request(None)]);
    assert_eq!(
        stdout(&out),
        format!(
            "run {RUN} running\nweb-1 baseline clean=3 finding=1 check_failed=0 not_checked=0\ndb-1 strict checking\nfingerprint: {FP2}\n"
        )
    );
    let (out, _) = status_run(response.clone(), &["--json"]);
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["error"] = Value::Null;
    expected["detail"] = Value::Null;
    assert_eq!(json_of(&out), expected);

    let complete = run_status(
        "complete",
        0,
        vec![run_target(
            "web-1",
            "baseline",
            "done",
            [4, 0, 0, 0, 0],
            Value::Null,
        )],
    );
    let (out, _) = status_run(complete, &[]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn status_of_one_target_of_a_run() {
    let response = run_results(
        "web-1",
        vec![
            check_entry("web-1", Some("open-port"), "clean", None),
            check_entry("web-1", Some("ssh-password-login"), "finding", None),
        ],
    );
    let (out, requests) = status_run(response, &["--results", "--target", "web-1"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(requests, [status_request(Some("web-1"))]);
    assert_eq!(
        stdout(&out),
        format!(
            "run {RUN} complete\nweb-1 baseline clean=1 finding=1 check_failed=0 not_checked=0\nweb-1 open-port clean\nweb-1 ssh-password-login finding\nfingerprint: {FP2}\n"
        )
    );
}

/// Runs `seawall <words>` against a fake gateway that answers one connection with each response,
/// and returns the output and the requests.
fn exchange(words: &[&str], responses: Vec<String>) -> (Output, Vec<Value>) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = Gateway::start(&socket, responses);
    let mut args = words.to_vec();
    args.extend_from_slice(&["--socket", socket.to_str().unwrap()]);
    let out = run(&args);
    (out, gateway.requests())
}

/// The commands that read pages, each with the answers that come before the first page when
/// web-1 has these counts.
fn page_readers(item: &Value) -> [(&'static [&'static str], Vec<String>); 3] {
    let status = run_status("complete", 1, vec![item.clone()]);
    let check = started(json!([{"target": "web-1", "profile": "baseline"}]));
    let retest = json!({
        "ok": true, "corr": RUN, "targets": [{"target": "web-1", "profile": null}],
        "skipped": [], "skipped_checks": [], "fingerprint": FP,
    });
    [
        (&["check"], vec![check, status.clone()]),
        (&["retest"], vec![retest.to_string(), status]),
        (
            &["status", "--run", RUN, "--results", "--target", "web-1"],
            Vec::new(),
        ),
    ]
}

/// Five entries of web-1. The first three are the lines of the target.
fn five_entries() -> Vec<Value> {
    ["a", "b", "c", "d", "e"]
        .iter()
        .map(|id| check_entry("web-1", Some(id), "clean", None))
        .collect()
}

#[test]
fn one_page_and_three_pages_give_the_same_output() {
    let lines = &five_entries()[..3];
    let item = target_of("web-1", "baseline", lines);
    let one = [page("complete", &item, lines, 0, None)];
    let three = [
        page("complete", &item, &lines[..1], 0, Some(1)),
        page("complete", &item, &lines[1..2], 1, Some(2)),
        page("complete", &item, &lines[2..], 2, None),
    ];
    for (words, before) in page_readers(&item) {
        let read = |pages: &[Value], extra: &[&str]| {
            let mut responses = before.clone();
            responses.extend(pages.iter().map(Value::to_string));
            let (out, requests) = exchange(&[words, extra].concat(), responses);
            assert_eq!(stderr(&out), "", "{words:?}");
            assert_eq!(requests.len(), before.len() + pages.len());
            for (from, request) in requests[before.len()..].iter().enumerate() {
                let mut expected = status_request(Some("web-1"));
                expected["from"] = json!(from);
                assert_eq!(request, &expected);
            }
            (out.status.code(), stdout(&out))
        };
        let text = read(&one, &[]);
        assert!(
            text.1
                .contains("web-1 a clean\nweb-1 b clean\nweb-1 c clean\n")
        );
        assert_eq!(read(&three, &[]), text, "{words:?}");
        let json = read(&one, &["--json"]);
        assert_eq!(read(&three, &["--json"]), json, "{words:?}");
        let json: Value = serde_json::from_str(&json.1).unwrap();
        assert_eq!(json["lines"], json!(lines));
        for key in ["from", "next"] {
            assert_eq!(json.get(key), None, "{words:?}");
        }
    }
}

/// A gateway that gives other pages than it should gets `bad_response`, and the command ends.
#[test]
fn pages_that_do_not_fit_are_a_bad_response() {
    let lines = five_entries();
    let item = target_of("web-1", "baseline", &lines[..3]);
    let of = |lines: &[Value], from, next| page("complete", &item, lines, from, next);
    let first = of(&lines[..1], 0, Some(1));
    let without = |key: &str| {
        let mut page = of(&lines[..3], 0, None);
        page.as_object_mut().unwrap().remove(key);
        page
    };
    let cases = [
        ("the same page again", vec![first.clone(), first.clone()]),
        (
            "the same line on the next page",
            vec![first.clone(), of(&lines[..1], 1, Some(2))],
        ),
        ("back", vec![first.clone(), of(&lines[1..2], 1, Some(0))]),
        ("no step", vec![first.clone(), of(&lines[1..2], 1, Some(1))]),
        ("a skip", vec![of(&lines[..1], 0, Some(2))]),
        ("empty, and it goes on", vec![of(&[], 0, Some(1))]),
        ("empty, and the same again", vec![of(&[], 0, Some(0))]),
        (
            "no end",
            vec![
                first.clone(),
                of(&lines[1..2], 1, Some(2)),
                of(&lines[2..3], 2, Some(3)),
            ],
        ),
        ("too many", vec![of(&lines[..4], 0, None)]),
        ("too few", vec![first, of(&lines[1..2], 1, None)]),
        ("a next that is text", {
            let mut page = of(&lines[..1], 0, None);
            page["next"] = json!("1");
            vec![page]
        }),
        ("no from", vec![without("from")]),
        ("no next", vec![without("next")]),
        ("no corr", vec![without("corr")]),
        ("no lines", vec![without("lines")]),
    ];
    for (name, pages) in cases {
        for (words, before) in page_readers(&item) {
            let mut responses = before.clone();
            responses.extend(pages.iter().map(Value::to_string));
            let (out, requests) = exchange(words, responses.clone());
            assert_eq!(out.status.code(), Some(1), "{name}: {words:?}");
            assert!(stderr(&out).contains("bad_response"), "{name}: {words:?}");
            assert_eq!(last_line(&out), "fingerprint: unknown");
            assert_eq!(requests.len(), responses.len(), "{name}: {words:?}");
            let (out, _) = exchange(&[words, &["--json"]].concat(), responses);
            let json = json_of(&out);
            assert_eq!(json["error"], "bad_response", "{name}: {words:?}");
            assert_eq!(json.get("lines"), None);
            assert_eq!(json["fingerprint"], Value::Null);
            if words != ["status", "--run", RUN, "--results", "--target", "web-1"] {
                assert_eq!(json["corr"], RUN, "{name}: {words:?}");
            }
        }
    }
}

/// The number of lines is held to a limit before the command asks for the next page.
#[test]
fn a_count_over_the_limit_is_a_bad_response() {
    let lines = &five_entries()[..1];
    for (counts, refused) in [
        ([10_000, 0, 0, 0, 0], false),
        ([10_000, 1, 0, 0, 0], true),
        ([u64::MAX, u64::MAX, 0, 0, 0], true),
    ] {
        let item = run_target("web-1", "baseline", "done", counts, Value::Null);
        let first = page("complete", &item, lines, 0, Some(1)).to_string();
        for (words, before) in page_readers(&item) {
            // The answer that gives the count: the last one before the pages, or the first page.
            let of_count = before.len().max(1);
            let mut responses = before;
            responses.push(first.clone());
            responses.push(r#"{"ok":false,"error":"record_unreadable"}"#.into());
            let (out, requests) = exchange(words, responses.clone());
            let text = stderr(&out);
            assert_eq!(out.status.code(), Some(1));
            if refused {
                assert!(text.contains("bad_response"), "{text}");
                assert_eq!(requests.len(), of_count, "{words:?}");
            } else {
                assert!(text.contains("record_unreadable"), "{text}");
                assert_eq!(requests.len(), responses.len(), "{words:?}");
            }
        }
    }
}

/// A run that goes can write lines between two pages. The output holds the lines that the first
/// page counted.
#[test]
fn the_results_of_a_running_run_end_at_the_first_count() {
    let lines = five_entries();
    let item = target_of("web-1", "baseline", &lines[..3]);
    let later = target_of("web-1", "baseline", &lines);
    let words = ["status", "--run", RUN, "--results", "--target", "web-1"];
    for (state, end) in [("running", None), ("complete", None), ("running", Some(5))] {
        let mut second = page(state, &later, &lines[2..], 2, end);
        second["fingerprint"] = json!(FP);
        let pages = |first: &str| {
            vec![
                page(first, &item, &lines[..2], 0, Some(2)).to_string(),
                second.to_string(),
            ]
        };
        let (out, _) = exchange(&words, pages("running"));
        assert_eq!(stderr(&out), "");
        assert_eq!(
            stdout(&out),
            format!(
                "run {RUN} running\nweb-1 baseline clean=3 finding=0 check_failed=0 not_checked=0\nweb-1 a clean\nweb-1 b clean\nweb-1 c clean\nfingerprint: {FP2}\n"
            )
        );
        let (out, _) = exchange(&[&words[..], &["--json"]].concat(), pages("running"));
        let json = json_of(&out);
        assert_eq!(json["state"], "running");
        assert_eq!(json["targets"], json!([item]));
        assert_eq!(json["lines"], json!(lines[..3]));
        assert_eq!(json["fingerprint"], FP2);
        // After a first page of an ended run, the same second page has too many lines.
        let (out, _) = exchange(&words, pages("complete"));
        assert!(stderr(&out).contains("bad_response"), "{}", stderr(&out));
    }
}

/// The lines of the first page are printed when the second one fails.
#[test]
fn a_second_page_that_fails_leaves_the_lines_of_the_first() {
    let lines = &five_entries()[..3];
    let item = target_of("web-1", "baseline", lines);
    for (words, before) in page_readers(&item) {
        let mut responses = before;
        responses.push(page("complete", &item, &lines[..2], 0, Some(2)).to_string());
        responses.push(r#"{"ok":false,"error":"record_unreadable","detail":"x"}"#.into());
        let (out, _) = exchange(words, responses.clone());
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stdout(&out).ends_with("web-1 a clean\nweb-1 b clean\nfingerprint: unknown\n"),
            "{}",
            stdout(&out)
        );
        let text = stderr(&out);
        assert!(text.contains("record_unreadable"), "{text}");
        assert_eq!(
            text.contains("has ended: seawall status"),
            words[0] != "status"
        );
        let (out, _) = exchange(&[words, &["--json"]].concat(), responses);
        assert_eq!(out.status.code(), Some(1));
        let json = json_of(&out);
        assert_eq!(json["error"], "record_unreadable");
        assert_eq!(json.get("lines"), None);
    }
}

#[test]
fn status_of_an_unknown_run() {
    let (out, _) = status_run(r#"{"ok":false,"error":"unknown_run"}"#.into(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "seawall: status refused: unknown_run\n");
    assert_eq!(stdout(&out), "fingerprint: unknown\n");

    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    let out = run(&[
        "--json",
        "status",
        "--run",
        RUN,
        "--socket",
        socket.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out)["error"], "gateway_unreachable");
}

// ---- report ----

/// Runs `seawall report` against a fake gateway with one response, and returns the output and
/// the request line.
fn report(response: String, extra: &[&str]) -> (Output, String) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = fake_gateway(&socket, response);
    let mut args = vec!["report", "--socket", socket.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = run(&args);
    (out, gateway.join().unwrap())
}

/// The counts of an area or exposure: clean, finding, check_failed and not_checked.
fn report_counts(counts: [u64; 4]) -> Value {
    json!({
        "clean": counts[0], "finding": counts[1],
        "check_failed": counts[2], "not_checked": counts[3],
    })
}

fn report_answer(exit: u8, targets: Vec<Value>) -> String {
    json!({"ok": true, "targets": targets, "exit": exit, "fingerprint": FP}).to_string()
}

/// A checked target with two findings of different ranks.
fn report_target() -> Value {
    json!({
        "target": "web-1",
        "profile": "strict",
        "corr": RUN,
        "time": "2026-12-18T00:00:00Z",
        "no_checks": null,
        "by_area": {
            "accounts": report_counts([1, 0, 1, 0]),
            "ssh": report_counts([0, 2, 0, 1]),
        },
        "by_exposure": {
            "hardening": report_counts([1, 1, 0, 1]),
            "initial-access": report_counts([0, 1, 1, 0]),
        },
        "findings": [
            {"check": "ssh-password-login", "rank": 1, "items": 1},
            {"check": "a-hardening-check", "rank": 4, "items": 3},
        ],
    })
}

/// A target with no check line, with this state and reason.
fn report_unchecked(name: &str, profile: Value, time: Value, state: &str, reason: &str) -> Value {
    json!({
        "target": name, "profile": profile, "corr": null, "time": time,
        "no_checks": {"state": state, "reason": reason},
        "by_area": {}, "by_exposure": {}, "findings": [],
    })
}

#[test]
fn report_prints_findings_exposures_and_areas() {
    let time = json!("2026-12-18T00:00:00Z");
    let response = report_answer(
        1,
        vec![
            report_target(),
            report_unchecked(
                "db-1",
                json!("baseline"),
                time,
                "refused",
                "host_key_mismatch",
            ),
            report_unchecked(
                "app-1",
                Value::Null,
                Value::Null,
                "not_checked",
                "no_complete_run",
            ),
        ],
    );
    let (out, request) = report(response.clone(), &[]);
    assert_eq!(request, "{\"op\":\"report\"}\n");
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 strict clean=1 finding=2 check_failed=1 not_checked=1 time=2026-12-18T00:00:00Z\n\
             web-1 ssh-password-login rank=1 items=1\n\
             web-1 a-hardening-check rank=4 items=3\n\
             web-1 exposure initial-access clean=0 finding=1 check_failed=1 not_checked=0\n\
             web-1 exposure hardening clean=1 finding=1 check_failed=0 not_checked=1\n\
             web-1 area accounts clean=1 finding=0 check_failed=1 not_checked=0\n\
             web-1 area ssh clean=0 finding=2 check_failed=0 not_checked=1\n\
             db-1 baseline refused host_key_mismatch time=2026-12-18T00:00:00Z\n\
             app-1 - not_checked no_complete_run time=-\n\
             fingerprint: {FP}\n"
        )
    );

    let (out, _) = report(response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["error"] = Value::Null;
    expected["detail"] = Value::Null;
    assert_eq!(json_of(&out), expected);
}

#[test]
fn report_of_one_target_exits_with_the_answer() {
    let mut target = report_target();
    target["by_area"] = json!({"ssh": report_counts([1, 0, 0, 0])});
    target["by_exposure"] = json!({"initial-access": report_counts([1, 0, 0, 0])});
    target["findings"] = json!([]);
    let (out, request) = report(report_answer(0, vec![target]), &["--target", "web-1"]);
    assert_eq!(request, "{\"op\":\"report\",\"target\":\"web-1\"}\n");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(last_line(&out), format!("fingerprint: {FP}"));
}

/// A target on a release that only the release check covers has a finding and a target line. The
/// target line decides the state of its first line, so the target never reads as fully checked.
#[test]
fn report_of_a_target_with_a_finding_and_a_target_line() {
    let time = json!("2026-12-18T00:00:00Z");
    let reason = "no_checks_for_distribution";
    let mut target = report_unchecked("old-1", json!("baseline"), time, "not_checked", reason);
    target["by_area"] = json!({"boot": report_counts([0, 1, 0, 0])});
    target["by_exposure"] = json!({"initial-access": report_counts([0, 1, 0, 0])});
    target["findings"] = json!([{"check": "boot-os-supported", "rank": 1, "items": 1}]);
    let (out, _) = report(report_answer(1, vec![target]), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "old-1 baseline not_checked no_checks_for_distribution time=2026-12-18T00:00:00Z\n\
             old-1 boot-os-supported rank=1 items=1\n\
             old-1 exposure initial-access clean=0 finding=1 check_failed=0 not_checked=0\n\
             old-1 area boot clean=0 finding=1 check_failed=0 not_checked=0\n\
             fingerprint: {FP}\n"
        )
    );
}

#[test]
fn report_refused_malformed_and_with_no_gateway() {
    let refusal = format!(r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#);
    let (out, _) = report(refusal, &["--target", "web-9"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "seawall: report refused: not_in_scope\n");
    assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));

    let mut no_counts = report_target();
    no_counts["by_area"] = Value::Null;
    let no_fingerprint = json!({"ok": true, "targets": [], "exit": 0}).to_string();
    for bad in [
        report_answer(7, vec![]),
        report_answer(0, vec![no_counts]),
        no_fingerprint,
        "not json".into(),
    ] {
        let (out, _) = report(bad.clone(), &["--json"]);
        assert_eq!(out.status.code(), Some(1), "{bad}");
        assert_eq!(json_of(&out)["error"], "bad_response", "{bad}");
    }

    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    let out = run(&["--json", "report", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out)["error"], "gateway_unreachable");
}

// ---- status ----

fn check_event(target: &str, check: &str, state: State, reason: Option<&str>) -> Event {
    Event {
        version: evidence::VERSION,
        installation: "test-installation".into(),
        time: "2026-12-18T00:00:00Z".into(),
        corr: None,
        kind: Kind::Check,
        component: Some("gateway".into()),
        target: Some(target.into()),
        action: Some("check".into()),
        inputs: json!({"op": "check"}),
        outputs: json!({"check": check, "class": "human-only", "fact": "listening", "reason": reason, "results": []}),
        state: Some(state),
    }
}

/// The lines of a complete run of `check` on the targets of these events.
fn complete_run(corr: &str, events: &[Event]) -> Vec<Event> {
    let targets: BTreeSet<&str> = events.iter().filter_map(|e| e.target.as_deref()).collect();
    let end = |phase: &str| {
        let mut event = check_event("x", "x", State::Clean, None);
        event.kind = Kind::Run;
        event.target = None;
        event.state = None;
        event.outputs = json!({"phase": phase, "targets": targets});
        event
    };
    let mut run = [vec![end("started")], events.to_vec(), vec![end("complete")]].concat();
    for event in &mut run {
        event.corr = Some(corr.into());
    }
    run
}

/// Writes the events and returns the last fingerprint.
fn append_all(writer: &mut Writer, events: &[Event]) -> String {
    let mut fp = String::new();
    for event in events {
        fp = writer.append(event).unwrap();
    }
    fp
}

fn status(record: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["status", "--record", record.to_str().unwrap()];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn status_shows_the_latest_state_of_each_check() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let mut writer = Writer::open(&record, 1 << 20).unwrap();
    let first = [
        check_event("web-1", "open-port", State::Finding, None),
        check_event("db-1", "open-port", State::Clean, None),
    ];
    append_all(&mut writer, &complete_run("r1", &first));
    // Lines that do not count: a scope_check line, a gate line of check and a refusal.
    writer.append(&event(1)).unwrap();
    let mut gate = check_event("web-2", "x", State::CheckFailed, Some("unreachable"));
    gate.outputs = json!({"reason": "unreachable", "detail": "timeout"});
    writer.append(&gate).unwrap();
    let mut refusal = check_event("web-3", "x", State::Clean, None);
    refusal.kind = Kind::Refusal;
    refusal.state = None;
    refusal.outputs = json!({"reason": "host_key_mismatch"});
    writer.append(&refusal).unwrap();
    // The second run: the finding is gone and a read fails.
    let second = [
        check_event("web-1", "open-port", State::Clean, None),
        check_event(
            "web-1",
            "account-lock",
            State::CheckFailed,
            Some("read_failed"),
        ),
    ];
    let fp = append_all(&mut writer, &complete_run("r2", &second));
    drop(writer);

    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "db-1 open-port clean\nweb-1 account-lock check_failed read_failed\nweb-1 open-port clean\nfingerprint: {fp}\n"
        )
    );

    let out = status(&record, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        json_of(&out),
        json!({
            "ok": true,
            "error": null,
            "detail": null,
            "scope_error": null,
            "checks": [
                {"target": "db-1", "check": "open-port", "state": "clean", "reason": null, "seq": 3, "time": "2026-12-18T00:00:00Z"},
                {"target": "web-1", "check": "account-lock", "state": "check_failed", "reason": "read_failed", "seq": 10, "time": "2026-12-18T00:00:00Z"},
                {"target": "web-1", "check": "open-port", "state": "clean", "reason": null, "seq": 9, "time": "2026-12-18T00:00:00Z"},
            ],
            "fingerprint": fp,
        })
    );
}

#[test]
fn status_all_clean() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let mut writer = Writer::open(&record, 1 << 20).unwrap();
    let [finding, clean] = [State::Finding, State::Clean]
        .map(|state| complete_run("r1", &[check_event("web-1", "open-port", state, None)]));
    append_all(&mut writer, &finding);
    let fp = append_all(&mut writer, &clean);
    drop(writer);
    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("web-1 open-port clean\nfingerprint: {fp}\n")
    );
    let out = status(&record, &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out)["checks"][0]["state"], "clean");
}

/// The target line comes before the line of the release check, so a record that ends between them
/// never reads as clean, and neither does a record with both.
#[test]
fn status_keeps_the_target_line_beside_the_release_check() {
    const TARGET: &str = "old-1 - not_checked no_checks_for_distribution\n";
    const RELEASE: &str = "old-1 boot-os-supported clean\n";
    let mut target_line = check_event("old-1", "x", State::NotChecked, None);
    target_line.outputs = json!({
        "check": null,
        "checks": 0,
        "reason": "no_checks_for_distribution",
        "os_release": "debian 10",
    });
    let release = check_event("old-1", "boot-os-supported", State::Clean, None);
    let retest = |event: &Event| {
        let mut event = event.clone();
        event.action = Some("retest".into());
        event
    };
    let (target_again, release_again) = (retest(&target_line), retest(&release));
    let both = format!("{TARGET}{RELEASE}");
    let cases = [
        // The first run ended between the two lines, or a run after a complete one did.
        (vec![&target_line], TARGET),
        (vec![&target_line, &release, &target_line], both.as_str()),
        // A complete run, and a retest after it.
        (vec![&target_line, &release], &both),
        (
            vec![&target_line, &release, &target_again, &release_again],
            &both,
        ),
    ];
    for (events, text) in cases {
        let dir = TempDir::new();
        let record = dir.path("record");
        let mut writer = Writer::open(&record, 1 << 20).unwrap();
        let mut fp = String::new();
        for event in events {
            fp = writer.append(event).unwrap();
        }
        drop(writer);
        let out = status(&record, &[]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("{text}fingerprint: {fp}\n"));
    }

    // The server got a release that the other checks cover.
    let dir = TempDir::new();
    let record = dir.path("record");
    let mut writer = Writer::open(&record, 1 << 20).unwrap();
    let login = check_event("old-1", "ssh-password-login", State::Clean, None);
    append_all(
        &mut writer,
        &complete_run("r1", &[target_line, release.clone()]),
    );
    append_all(&mut writer, &complete_run("r2", &[release, login]));
    drop(writer);
    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!stdout(&out).contains("not_checked"), "{}", stdout(&out));
}

#[test]
fn status_of_an_empty_record() {
    let dir = TempDir::new();
    let record = dir.path("record");
    fs::create_dir(&record).unwrap();
    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), format!("fingerprint: {ZERO_FINGERPRINT}\n"));
    let out = status(&record, &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let json = json_of(&out);
    assert_eq!(json["checks"], json!([]));
    assert_eq!(json["fingerprint"], ZERO_FINGERPRINT);
}

#[test]
fn status_of_a_broken_record() {
    let dir = TempDir::new();
    let record = dir.path("record");
    write_record(&record);
    break_record(&record);
    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("record_broken"), "{}", stderr(&out));
    assert_eq!(stdout(&out), "fingerprint: unknown\n");
    let out = status(&record, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"], "record_broken");
    assert!(json["detail"].is_string());
    assert_eq!(json["fingerprint"], Value::Null);
    assert!(json.get("checks").is_none());
}

#[test]
fn status_of_a_missing_folder() {
    let dir = TempDir::new();
    let missing = dir.path("missing");
    let out = status(&missing, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("record_io"), "{}", stderr(&out));
    assert_eq!(last_line(&out), "fingerprint: unknown");
    let out = status(&missing, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "record_io");
    assert_eq!(json["fingerprint"], Value::Null);
}

// ---- evidence ----

#[test]
fn evidence_verify_whole_record() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let fp = write_record(&record);
    let out = run(&["evidence", "verify", "--record", record.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), format!("record: whole\nfingerprint: {fp}\n"));

    let out = run(&[
        "evidence",
        "verify",
        "--json",
        "--record",
        record.to_str().unwrap(),
    ]);
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["fingerprint"], fp);
    // The whole line: the record of the installation gets no field of the audit folder.
    assert_eq!(
        stdout(&out),
        format!("{{\"detail\":null,\"error\":null,\"fingerprint\":\"{fp}\",\"ok\":true}}\n")
    );
}

/// A copy of the fixed audit folder of crates/evidence in `dir`/export, its anchor beside it, and
/// its last fingerprint.
fn audit_copy(dir: &TempDir) -> (PathBuf, PathBuf, String) {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../evidence/tests/sample/audit");
    let copied = Command::new("cp")
        .arg("-R")
        .arg(sample.join("export"))
        .arg(sample.join("last-fingerprint"))
        .arg(&dir.0)
        .status()
        .unwrap();
    assert!(copied.success());
    let anchor = dir.path("last-fingerprint");
    let fp = fs::read_to_string(&anchor).unwrap().trim_end().to_string();
    (dir.path("export"), anchor, fp)
}

/// Runs `evidence verify` on the audit folder with its content and its file list.
fn verify_folder(export: &Path, extra: &[&str]) -> Output {
    Command::new(BIN)
        .args(["evidence", "verify", "--content"])
        .arg(export.join("content"))
        .arg("--manifest")
        .arg(export.join("manifest.json"))
        .arg(export.join("record"))
        .args(extra)
        .output()
        .unwrap()
}

/// Changes the file list of the audit folder and writes it in its canonical form.
fn edit_list(export: &Path, change: impl FnOnce(&mut Value)) {
    let path = export.join("manifest.json");
    let mut list: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    change(&mut list);
    fs::write(path, format!("{list:#}\n")).unwrap();
}

/// Removes the content folder and its entries of the file list.
fn leave_content_out(export: &Path) {
    fs::remove_dir_all(export.join("content")).unwrap();
    edit_list(export, |list| {
        list["content"] = json!(false);
        let files = list["files"].as_array_mut().unwrap();
        files.retain(|f| !f["path"].as_str().unwrap().starts_with("content/"));
    });
}

#[test]
fn evidence_verify_audit_folder() {
    let dir = TempDir::new();
    let (export, anchor, fp) = audit_copy(&dir);
    let anchor = anchor.to_str().unwrap();
    for (extra, word) in [(&[][..], "not given"), (&["--anchor", anchor], "ok")] {
        let out = verify_folder(&export, extra);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "chain: ok {fp}\nanchor: {word}\nmanifest: ok 7 files\ncontent: ok 4 files\n\
                 fingerprint: {fp}\n"
            )
        );
        let out = verify_folder(&export, &[extra, &["--json"]].concat());
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            json_of(&out),
            json!({
                "ok": true, "error": null, "detail": null, "fingerprint": fp,
                "chain": "ok", "anchor": word, "manifest": "ok", "content": "ok",
                "manifest_files": 7, "content_files": 4,
            })
        );
    }

    // A record alone.
    let record = export.join("record");
    let record = record.to_str().unwrap();
    let out = run(&["evidence", "verify", "--anchor", anchor, record]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "chain: ok {fp}\nanchor: ok\nmanifest: not given\ncontent: not given\n\
             fingerprint: {fp}\n"
        )
    );
    let json = json_of(&run(&["evidence", "verify", record, "--json"]));
    assert_eq!(json["anchor"], "not given");
    assert_eq!(json["manifest"], "not given");
    assert_eq!(json["content"], "not given");
    assert_eq!(json["manifest_files"], Value::Null);
    assert_eq!(json["content_files"], Value::Null);
}

#[test]
fn evidence_verify_audit_folder_without_content() {
    let dir = TempDir::new();
    let (export, _, fp) = audit_copy(&dir);
    leave_content_out(&export);
    let out = verify_folder(&export, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "chain: ok {fp}\nanchor: not given\nmanifest: ok 3 files\ncontent: not included\n\
             fingerprint: {fp}\n"
        )
    );
    let json = json_of(&verify_folder(&export, &["--json"]));
    assert_eq!(json["content"], "not included");
    assert_eq!(json["manifest_files"], 3);
    assert_eq!(json["content_files"], Value::Null);
}

#[test]
fn evidence_verify_audit_folder_names_the_first_failed_check() {
    type Change = fn(&Path);
    let cases: [(&str, &str, bool, Change); 4] = [
        ("chain", "record_broken", false, |export| {
            let file = export.join("record/evidence-000001.jsonl");
            let text = fs::read_to_string(&file).unwrap();
            let edited = text.replacen("09:00:00Z", "09:00:09Z", 1);
            assert_ne!(text, edited);
            fs::write(file, edited).unwrap();
        }),
        ("anchor", "anchor_mismatch", true, |export| {
            let anchor = export.with_file_name("last-fingerprint");
            fs::write(anchor, "0".repeat(64)).unwrap();
        }),
        ("manifest", "size_mismatch", true, |export| {
            fs::write(export.join("README.txt"), "short").unwrap();
        }),
        ("content", "content_missing", true, |export| {
            fs::remove_dir_all(export.join("content")).unwrap();
            fs::create_dir(export.join("content")).unwrap();
            edit_list(export, |list| {
                let files = list["files"].as_array_mut().unwrap();
                files.retain(|f| !f["path"].as_str().unwrap().starts_with("content/"));
            });
        }),
    ];
    for (check, reason, chain_passed, change) in cases {
        let dir = TempDir::new();
        let (export, anchor, fp) = audit_copy(&dir);
        change(&export);
        let extra = ["--anchor", anchor.to_str().unwrap()];
        let out = verify_folder(&export, &extra);
        assert_eq!(out.status.code(), Some(1), "{check}");
        let shown = if chain_passed { fp.as_str() } else { "unknown" };
        assert_eq!(
            stdout(&out),
            format!("{check}: {reason}\nfingerprint: {shown}\n")
        );
        let out_json = verify_folder(&export, &[&extra[..], &["--json"]].concat());
        assert_eq!(out_json.status.code(), Some(1), "{check}");
        let json = json_of(&out_json);
        let detail = json["detail"].as_str().unwrap();
        assert_eq!(stderr(&out), format!("seawall: {reason}: {detail}\n"));
        let fp = if chain_passed { json!(fp) } else { Value::Null };
        assert_eq!(
            json,
            json!({
                "ok": false, "error": reason, "detail": detail, "fingerprint": fp, "check": check,
            })
        );
    }
}

#[test]
fn evidence_verify_refuses_a_folder_with_no_record_file() {
    let dir = TempDir::new();
    let (export, _, _) = audit_copy(&dir);
    let export = export.to_str().unwrap();
    let out = run(&["evidence", "verify", export]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        "chain: record_missing\nfingerprint: unknown\n"
    );
    let out_json = run(&["evidence", "verify", export, "--json"]);
    assert_eq!(out_json.status.code(), Some(1));
    let json = json_of(&out_json);
    let detail = json["detail"].as_str().unwrap();
    assert_eq!(stderr(&out), format!("seawall: record_missing: {detail}\n"));
    assert_eq!(
        json,
        json!({
            "ok": false, "error": "record_missing", "detail": detail, "fingerprint": null,
            "check": "chain",
        })
    );
}

/// The names, the bytes and the modes of the files under `root`.
fn contents(root: &Path) -> Vec<(PathBuf, Vec<u8>, u32)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let bytes = if path.is_dir() {
                pending.push(path.clone());
                Vec::new()
            } else {
                fs::read(&path).unwrap()
            };
            let mode = mode(&path);
            found.push((path, bytes, mode));
        }
    }
    found.sort();
    found
}

/// The auditor's command from inside a read-only folder that holds the program, with an empty
/// environment. A test cannot change its user, so the empty environment stands for a user with no
/// installation.
#[test]
fn evidence_verify_from_inside_the_audit_folder() {
    let dir = TempDir::new();
    let (export, _, fp) = audit_copy(&dir);
    let program = export.join("seawall");
    // A child process copies the program: a file that this process still has open for writing in
    // another thread's fork cannot be started on Linux.
    let copied = Command::new("cp").arg(BIN).arg(&program).status().unwrap();
    assert!(copied.success());
    let bytes = fs::read(&program).unwrap();
    edit_list(&export, |list| {
        let files = list["files"].as_array_mut().unwrap();
        files.push(json!({
            "path": "seawall", "sha256": hex_sha256(&bytes), "size": bytes.len(),
        }));
    });
    for folder in ["record", "content", ""] {
        let path = export.join(folder);
        fs::set_permissions(path, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let before = contents(&export);
    let out = Command::new("./seawall")
        .args(["evidence", "verify", "--anchor", "../last-fingerprint"])
        .args(["--content", "content", "--manifest", "manifest.json"])
        .arg("record")
        .current_dir(&export)
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "chain: ok {fp}\nanchor: ok\nmanifest: ok 8 files\ncontent: ok 4 files\n\
             fingerprint: {fp}\n"
        )
    );
    assert!(contents(&export) == before, "the run changed the folder");
}

#[test]
fn evidence_verify_broken_record() {
    let dir = TempDir::new();
    let record = dir.path("record");
    write_record(&record);
    break_record(&record);
    let out = run(&["evidence", "verify", "--record", record.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("record_broken"), "{}", stderr(&out));
    assert_eq!(last_line(&out), "fingerprint: unknown");
}

#[test]
fn evidence_verify_missing_and_empty_folder() {
    let dir = TempDir::new();
    let missing = dir.path("missing");
    let out = run(&[
        "evidence",
        "verify",
        "--json",
        "--record",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "record_io");
    assert_eq!(json["fingerprint"], Value::Null);

    let empty = dir.path("empty");
    fs::create_dir(&empty).unwrap();
    let out = run(&["evidence", "verify", "--record", empty.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(last_line(&out), format!("fingerprint: {ZERO_FINGERPRINT}"));
}

#[test]
fn evidence_export_copies_the_record() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let fp = write_record(&record);
    fs::write(record.join("gateway.lock"), "").unwrap();
    let export = dir.path("export");
    let out = run(&[
        "evidence",
        "export",
        export.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "exported 2 files to {}\nfingerprint: {fp}\n",
            export.display()
        )
    );
    assert_eq!(mode(&export), 0o700);
    let mut names: Vec<String> = fs::read_dir(&export)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["evidence-000001.jsonl", "evidence-000002.jsonl"]);
    for name in &names {
        assert_eq!(
            fs::read(export.join(name)).unwrap(),
            fs::read(record.join(name)).unwrap()
        );
    }
    assert_eq!(evidence::verify_chain(&export).unwrap(), fp);
}

#[test]
fn evidence_export_refuses_an_existing_folder() {
    let dir = TempDir::new();
    let record = dir.path("record");
    write_record(&record);
    let export = dir.path("export");
    fs::create_dir(&export).unwrap();
    fs::write(export.join("keep"), "x").unwrap();
    let out = run(&[
        "--json",
        "evidence",
        "export",
        export.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out)["error"], "export_exists");
    assert_eq!(fs::read_dir(&export).unwrap().count(), 1);
    assert_eq!(fs::read_to_string(export.join("keep")).unwrap(), "x");
}

#[test]
fn evidence_export_of_a_broken_record_leaves_no_folder() {
    let dir = TempDir::new();
    let record = dir.path("record");
    write_record(&record);
    break_record(&record);
    let export = dir.path("export");
    let out = run(&[
        "evidence",
        "export",
        export.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("record_broken"), "{}", stderr(&out));
    assert!(!export.exists());
}

fn verifier() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/verify_chain.py")
}

#[test]
fn evidence_anchor_writes_the_fingerprint() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let fp = write_record(&record);
    let anchor = dir.path("anchor");
    let tmp = dir.path("anchor.tmp");
    // A leftover from a run that stopped.
    fs::write(&tmp, "partial").unwrap();
    let anchor_args = [
        "evidence",
        "anchor",
        anchor.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
    ];
    let out = run(&anchor_args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("anchor: {}\nfingerprint: {fp}\n", anchor.display())
    );
    assert_eq!(fs::read_to_string(&anchor).unwrap(), format!("{fp}\n"));
    assert!(!tmp.exists());

    let verify = Command::new("python3")
        .arg(verifier())
        .arg("--anchor")
        .arg(&anchor)
        .arg(&record)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(
        stdout(&verify).contains("verify_chain: OK"),
        "{}",
        stdout(&verify)
    );

    let fp2 = append_line(&record, 4);
    assert_ne!(fp, fp2);
    let out = run(&anchor_args);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&anchor).unwrap(), format!("{fp2}\n"));
    assert!(!tmp.exists());

    let out = run(&[
        "--json",
        "evidence",
        "anchor",
        anchor.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
    ]);
    let json = json_of(&out);
    assert_eq!(json["anchor"], anchor.to_str().unwrap());
    assert_eq!(json["fingerprint"], fp2);
}

#[test]
fn evidence_anchor_of_a_broken_record_writes_nothing() {
    let dir = TempDir::new();
    let record = dir.path("record");
    write_record(&record);
    let anchor = dir.path("anchor");
    fs::write(&anchor, "old\n").unwrap();
    break_record(&record);
    let out = run(&[
        "evidence",
        "anchor",
        anchor.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("record_broken"));
    assert_eq!(last_line(&out), "fingerprint: unknown");
    assert_eq!(fs::read_to_string(&anchor).unwrap(), "old\n");
    assert!(!dir.path("anchor.tmp").exists());
}

// ---- fix plan, fix approve, fix reverse, stop and resume ----

const PLAN_ID: &str = "p0123456789abcdef";

/// The time at which the gateway of the tests found the weakness.
const FOUND_AT: &str = "2026-12-18T08:14:00Z";

/// Runs `seawall <words> --socket <fake gateway> <extra>` and returns the output and the request
/// that the gateway got, parsed. The request line ends with a line feed.
fn ask_gateway(words: &[&str], response: String, extra: &[&str]) -> (Output, Value) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = fake_gateway(&socket, response);
    let mut args = words.to_vec();
    args.extend_from_slice(&["--socket", socket.to_str().unwrap()]);
    args.extend_from_slice(extra);
    let out = run(&args);
    let request = gateway.join().unwrap();
    assert!(request.ends_with('\n'), "{request}");
    (out, serde_json::from_str(&request).unwrap())
}

/// The JSON that `--json` prints for an accepted response: the response with `error` and
/// `detail` null.
fn as_printed(response: &str) -> Value {
    let mut expected: Value = serde_json::from_str(response).unwrap();
    expected["error"] = Value::Null;
    expected["detail"] = Value::Null;
    expected
}

/// The answer of `fix_plan` for this plan and its block.
fn plan_response(mut plan: Value, block: &str, line: Value) -> String {
    plan["block"] = json!(block);
    plan["block_sha256"] = json!(hex_sha256(block.as_bytes()));
    json!({"ok": true, "plan": plan, "found_at": FOUND_AT, "lines": [line], "fingerprint": FP2})
        .to_string()
}

fn ssh_plan() -> Value {
    json!({
        "plan_id": PLAN_ID,
        "check": "ssh-password-login",
        "argument": null,
        "step": "ssh_disable_password_login",
        "params": [],
        "reachability_affecting": true,
        "guard_delay": 300,
        "health": [{"health": "ssh_reconnect", "argument": null}],
        "expires": "2026-12-18T12:00:00Z",
    })
}

#[test]
fn fix_plan_with_a_guard_delay() {
    let response = plan_response(
        ssh_plan(),
        &ssh_block(PLAN_ID),
        check_entry("web-1", Some("ssh-password-login"), "finding", None),
    );
    let words = ["fix", "plan", "web-1", "ssh-password-login"];
    let (out, request) = ask_gateway(&words, response.clone(), &[]);
    assert_eq!(
        request,
        json!({"op": "fix_plan", "target": "web-1", "check": "ssh-password-login", "argument": null})
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 ssh-password-login finding (not signed)\n\
             {}\
             Approve       With \"seawall fix approve {PLAN_ID}\", an approver reads\n              \
             this again and decides. (not signed)\n\
             fingerprint: {FP2}\n",
            ssh_screen()
        )
    );

    let (out, _) = ask_gateway(&words, response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let mut expected = as_printed(&response);
    expected["target"] = json!("web-1");
    assert_eq!(json_of(&out), expected);
}

#[test]
fn fix_plan_with_an_argument_and_no_guard_delay() {
    let plan = json!({
        "plan_id": PLAN_ID,
        "check": "default-account-unlocked",
        "argument": "admin",
        "step": "account_lock",
        "params": ["admin"],
        "reachability_affecting": false,
        "guard_delay": null,
        "health": [{"health": "ssh_reconnect", "argument": null}],
        "expires": "2026-12-18T12:00:00Z",
    });
    let response = plan_response(
        plan,
        &block_of(PLAN_ID, StepType::AccountLock, &["admin"], None),
        check_entry("web-1", Some("default-account-unlocked"), "finding", None),
    );
    let (out, request) = ask_gateway(
        &[
            "--json",
            "fix",
            "plan",
            "web-1",
            "default-account-unlocked",
            "admin",
        ],
        response.clone(),
        &[],
    );
    assert_eq!(
        request,
        json!({"op": "fix_plan", "target": "web-1", "check": "default-account-unlocked", "argument": "admin"})
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out)["plan"]["guard_delay"], Value::Null);

    let (out, _) = ask_gateway(
        &["fix", "plan", "web-1", "default-account-unlocked", "admin"],
        response,
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    let text = stdout(&out);
    assert!(
        text.contains("\nFinding       default-account-unlocked admin\n"),
        "{text}"
    );
    assert!(
        text.contains("\nCan go wrong  A person or program that logs in as this account"),
        "{text}"
    );
    assert!(text.contains("This fix has no undo timer."), "{text}");
    assert_eq!(last_line(&out), format!("fingerprint: {FP2}"));
}

#[test]
fn fix_plan_not_a_finding() {
    let response = json!({
        "ok": false,
        "error": "not_a_finding",
        "lines": [check_entry("web-1", Some("ssh-password-login"), "clean", None)],
        "fingerprint": FP2,
    })
    .to_string();
    let words = ["fix", "plan", "web-1", "ssh-password-login"];
    let (out, _) = ask_gateway(&words, response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!("web-1 ssh-password-login clean\nfingerprint: {FP2}\n")
    );
    assert_eq!(stderr(&out), "seawall: fix plan refused: not_a_finding\n");

    let (out, _) = ask_gateway(&words, response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["detail"] = Value::Null;
    expected["target"] = json!("web-1");
    assert_eq!(json_of(&out), expected);
}

#[test]
fn fix_plan_not_reversible() {
    let detail = "libde265-0 1.0.11-1 is installed, and 1.1.3-0+deb13u1 fixes it on debian 13";
    let response = json!({
        "ok": false,
        "error": "not_reversible",
        "detail": detail,
        "lines": [check_entry("web-1", Some("package-below-fixed"), "finding", None)],
        "fingerprint": FP2,
    })
    .to_string();
    let words = ["fix", "plan", "web-1", "package-below-fixed", "libde265-0"];
    let (out, request) = ask_gateway(&words, response.clone(), &[]);
    assert_eq!(
        request,
        json!({"op": "fix_plan", "target": "web-1", "check": "package-below-fixed", "argument": "libde265-0"})
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 package-below-fixed finding\nadvice: {detail}\na person must fix this: seawall applies no fix for a human-only check\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(stderr(&out), "seawall: fix plan refused: not_reversible\n");

    let (out, _) = ask_gateway(&words, response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["target"] = json!("web-1");
    assert_eq!(json_of(&out), expected);

    // A gateway that sends no detail: no advice line.
    let response = json!({
        "ok": false,
        "error": "not_reversible",
        "lines": [check_entry("web-1", Some("package-below-fixed"), "finding", None)],
        "fingerprint": FP2,
    })
    .to_string();
    let (out, _) = ask_gateway(&words, response, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 package-below-fixed finding\na person must fix this: seawall applies no fix for a human-only check\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(stderr(&out), "seawall: fix plan refused: not_reversible\n");
}

#[test]
fn fix_plan_of_a_fix_that_is_not_available_yet() {
    let detail = "maxsessions 20: Set MaxSessions 10.";
    let response = json!({
        "ok": false,
        "error": "fix_not_yet_available",
        "detail": detail,
        "lines": [check_entry("web-1", Some("ssh-max-sessions"), "finding", None)],
        "fingerprint": FP2,
    })
    .to_string();
    let words = ["fix", "plan", "web-1", "ssh-max-sessions", "maxsessions"];
    let (out, request) = ask_gateway(&words, response.clone(), &[]);
    assert_eq!(
        request,
        json!({"op": "fix_plan", "target": "web-1", "check": "ssh-max-sessions", "argument": "maxsessions"})
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 ssh-max-sessions finding\nadvice: {detail}\na person must fix this: seawall does not apply this fix yet\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(
        stderr(&out),
        "seawall: fix plan refused: fix_not_yet_available\n"
    );

    let (out, _) = ask_gateway(&words, response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["target"] = json!("web-1");
    assert_eq!(json_of(&out), expected);
}

#[test]
fn fix_plan_of_a_fix_that_is_not_performed_yet() {
    let detail = "none none accept no no: Drop incoming traffic by default.";
    let response = json!({
        "ok": false,
        "error": "fix_not_yet_available",
        "detail": detail,
        "lines": [check_entry("web-1", Some("firewall-default-drop"), "finding", None)],
        "fingerprint": FP2,
    })
    .to_string();
    let words = ["fix", "plan", "web-1", "firewall-default-drop", "none"];
    let (out, _) = ask_gateway(&words, response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 firewall-default-drop finding\nadvice: {detail}\na person must fix this: seawall does not apply this fix yet\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(
        stderr(&out),
        "seawall: fix plan refused: fix_not_yet_available\n"
    );

    let (out, _) = ask_gateway(&words, response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["target"] = json!("web-1");
    assert_eq!(json_of(&out), expected);
}

#[test]
fn fix_plan_refusals() {
    for reason in ["stopped", "target_busy"] {
        let response = format!(r#"{{"ok":false,"error":"{reason}","fingerprint":"{FP}"}}"#);
        let (out, _) = ask_gateway(
            &["fix", "plan", "web-1", "open-port", "8080"],
            response,
            &[],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));
        assert_eq!(
            stderr(&out),
            format!("seawall: fix plan refused: {reason}\n")
        );
    }
    let response = format!(r#"{{"ok":false,"error":"target_busy","fingerprint":"{FP}"}}"#);
    let (out, _) = ask_gateway(
        &["fix", "plan", "web-1", "open-port", "8080"],
        response,
        &["--json"],
    );
    let json = json_of(&out);
    assert_eq!(json["error"], "target_busy");
    assert_eq!(json["fingerprint"], FP);
    assert_eq!(json["target"], "web-1");
}

#[test]
fn m2_commands_with_no_gateway() {
    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    let socket = socket.to_str().unwrap();
    for words in [
        &["fix", "plan", "web-1", "ssh-password-login"][..],
        &["fix", "approve", PLAN_ID, "--signatures", "sigs"],
        &["fix", "reverse", PLAN_ID],
        &["fix", "settle", "web-1"],
        &["stop"],
        &["resume"],
    ] {
        let mut args = words.to_vec();
        args.extend_from_slice(&["--socket", socket]);
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "{words:?}");
        assert!(
            stderr(&out).contains("gateway_unreachable"),
            "{}",
            stderr(&out)
        );
        assert_eq!(last_line(&out), "fingerprint: unknown");
        args.push("--json");
        let json = json_of(&run(&args));
        assert_eq!(json["error"], "gateway_unreachable");
        assert_eq!(json["fingerprint"], Value::Null);
    }
}

#[test]
fn fix_plan_bad_response() {
    let block = ssh_block(PLAN_ID).replace("ssh_disable_password_login", "reboot");
    let response = plan_response(
        ssh_plan(),
        &block,
        check_entry("web-1", Some("ssh-password-login"), "finding", None),
    );
    let words = ["fix", "plan", "web-1", "ssh-password-login"];
    let (out, _) = ask_gateway(&words, response, &[]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.starts_with("seawall: bad_response: "), "{err}");
    assert!(err.contains(PLAN_ID), "{err}");

    let (out, _) = ask_gateway(&words, "not json".into(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "bad_response");
    assert_eq!(json["fingerprint"], Value::Null);
}

fn run_response(state: &str, health: Value) -> String {
    json!({"ok": true, "plan_id": PLAN_ID, "target": "web-1", "state": state, "health": health, "fingerprint": FP2}).to_string()
}

/// A fake gateway that answers one connection with each response, in order, and returns the
/// request lines that it got. An empty response closes the connection with no answer. It stops when the test sets `done`, so a command that stops
/// early leaves the other responses unused.
struct Gateway {
    done: Arc<AtomicBool>,
    thread: JoinHandle<Vec<String>>,
}

impl Gateway {
    fn start(socket: &Path, responses: Vec<String>) -> Gateway {
        let listener = UnixListener::bind(socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let thread = thread::spawn(move || {
            let mut requests = Vec::new();
            let mut responses = responses.into_iter();
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let mut reader = BufReader::new(&stream);
                        let mut request = String::new();
                        reader.read_line(&mut request).unwrap();
                        requests.push(request);
                        let response = responses.next().expect("more requests than responses");
                        if response.is_empty() {
                            continue;
                        }
                        (&stream)
                            .write_all(format!("{response}\n").as_bytes())
                            .unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop.load(Ordering::SeqCst) {
                            return requests;
                        }
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        });
        Gateway { done, thread }
    }

    /// The request lines, parsed, after the command ended.
    fn requests(self) -> Vec<Value> {
        self.done.store(true, Ordering::SeqCst);
        self.thread
            .join()
            .unwrap()
            .iter()
            .map(|line| {
                assert!(line.ends_with('\n'), "{line}");
                serde_json::from_str(line).unwrap()
            })
            .collect()
    }
}

/// The approver key of the tests, made from a fixed seed, with the key id as its comment.
fn approver_key(seed: u8) -> PrivateKey {
    let mut key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]));
    key.set_comment("test-approver");
    key
}

/// Writes the key unencrypted with mode 0600, and its `.pub` file.
fn write_key(path: &Path, key: &PrivateKey) {
    fs::write(path, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let public = key.public_key().to_openssh().unwrap();
    fs::write(format!("{}.pub", path.display()), format!("{public}\n")).unwrap();
}

/// The plan block of a plan of the tests, as text.
fn block_of(plan: &str, step: StepType, args: &[&str], guard: Option<u64>) -> String {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let check = match step {
        StepType::AccountLock => "default-account-unlocked",
        StepType::FirewallRestrictPort => "management-port-public",
        _ => "ssh-password-login",
    };
    let block = PlanBlock {
        target: "web-1".into(),
        // The saved screens hold this. gitleaks takes a less plain value after the word "key" for a secret.
        host_key: format!("SHA256:{}", "A".repeat(43)),
        plan_id: plan.into(),
        finding: Finding {
            check: check.into(),
            item: args.first().cloned(),
        },
        step,
        recipe: protocol::recipe::checksum_of(
            step,
            &args,
            plan,
            guard,
            protocol::release::Family::Debian,
        )
        .unwrap(),
        args,
        guard,
        not_after: 1_798_000_000,
        nonce: "0123456789abcdef0123456789abcdef".into(),
    };
    String::from_utf8(block.to_bytes().unwrap()).unwrap()
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The `plan_show` answer for the block.
fn show_response(block: &str) -> String {
    let parsed = PlanBlock::parse(block.as_bytes()).unwrap();
    let words: Vec<&str> = parsed.args.iter().map(String::as_str).collect();
    let checks = parsed.step.health_checks(&words).into_iter();
    let health: Vec<String> = checks
        .map(|(health, argument)| match argument {
            Some(argument) => format!("{} {argument}", health.name()),
            None => health.name().to_string(),
        })
        .collect();
    json!({
        "ok": true,
        "plan_id": parsed.plan_id,
        "target": parsed.target,
        "block": block,
        "block_sha256": hex_sha256(block.as_bytes()),
        "card": {
            "check": parsed.finding.check,
            "step": parsed.step.name(),
            "words": parsed.args,
            "health": health,
            "worst_effect": parsed.step.worst_effect(&words),
        },
        "not_after": "2026-12-23T00:26:40Z",
        "found_at": FOUND_AT,
        "state": "pending",
    })
    .to_string()
}

fn ssh_block(plan: &str) -> String {
    block_of(plan, StepType::SshDisablePasswordLogin, &[], Some(300))
}

/// The saved screen of `fix approve` with the question, for a plan of each fix.
const SCREEN_SSH: &str = include_str!("fixtures/screen-ssh.txt");
const SCREEN_ACCOUNT: &str = include_str!("fixtures/screen-account.txt");
const SCREEN_FIREWALL: &str = include_str!("fixtures/screen-firewall.txt");

/// The screen of `ssh_block(PLAN_ID)` where nobody signs: without the key and the question.
fn ssh_screen() -> &'static str {
    let (screen, _) = SCREEN_SSH.split_once("Signed by").unwrap();
    screen.trim_start()
}

/// Checks that `signature` is the test key's signature over `block`, as the gateway and the
/// helper check it.
fn assert_signed(block: &str, signature: &Value, seed: u8) {
    let public = approver_key(seed).public_key().to_openssh().unwrap();
    let mut words = public.split(' ');
    let line = format!(
        "test-approver {} {}\n",
        words.next().unwrap(),
        words.next().unwrap()
    );
    let approvers = protocol::parse::approvers::parse(line.as_bytes()).unwrap();
    let signature = signature.as_str().unwrap();
    assert!(
        signature.ends_with("-----END SSH SIGNATURE-----\n"),
        "{signature}"
    );
    let id = protocol::sshsig::verify(block.as_bytes(), signature, &approvers.keys).unwrap();
    assert_eq!(id.as_str(), "test-approver");
}

/// Runs the command with `input` on standard input and returns its output. A command can end
/// before it reads its input, and the write then fails with `BrokenPipe`. The caller judges the
/// exit code and the error text of such a command, so this is not a failure here.
fn run_with_input(command: &mut Command, input: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let written = stdin.write_all(input.as_bytes());
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    if let Err(e) = written
        && e.kind() != ErrorKind::BrokenPipe
    {
        panic!(
            "the write to standard input failed: {e}; {}: {}",
            out.status,
            stderr(&out)
        );
    }
    out
}

/// The passphrase of the locked test key.
const PASSPHRASE: &str = "test pass";

/// What is on standard input of a command that has a terminal.
enum Stdin<'a> {
    /// The controlling terminal.
    Terminal,
    /// A pipe with this text, while the command has a controlling terminal.
    Pipe(&'a str),
    /// A terminal that is not the controlling terminal.
    Foreign,
}

/// Standard input, the steps and the environment of a run under a pseudo-terminal. Each step is a
/// text to wait for on the terminal and the text that is then typed.
type Terminal<'a> = (
    &'a Stdin<'a>,
    &'a [(&'a str, &'a str)],
    &'a [(&'a str, &'a str)],
);

/// Runs the command under a pseudo-terminal with `support/terminal.py`. Returns the output, and
/// what the command wrote to the terminal.
fn on_terminal(args: &[&str], (stdin, steps, env): Terminal<'_>) -> (Output, String) {
    let (stdin, input) = match stdin {
        Stdin::Terminal => ("terminal", ""),
        Stdin::Pipe(text) => ("pipe", *text),
        Stdin::Foreign => ("foreign", ""),
    };
    let mut command = vec![BIN];
    command.extend_from_slice(args);
    let spec = json!({"command": command, "stdin": stdin, "input": input, "steps": steps});
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/terminal.py");
    let ran = Command::new("python3")
        .arg(script)
        .arg(spec.to_string())
        // The agent and the askpass program of the person who runs the tests.
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_ASKPASS_REQUIRE")
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .expect("python3");
    assert!(ran.status.success(), "terminal.py: {}", stderr(&ran));
    let result: Value = serde_json::from_slice(&ran.stdout).unwrap();
    let text = |name: &str| result[name].as_str().unwrap().to_string();
    let code = i32::try_from(result["code"].as_i64().unwrap()).unwrap();
    // The raw wait status: the signal, or the exit code in the second byte.
    let status = ExitStatus::from_raw(if code < 0 { -code } else { code << 8 });
    let out = Output {
        status,
        stdout: text("stdout").into_bytes(),
        stderr: text("stderr").into_bytes(),
    };
    (out, text("terminal"))
}

/// The end of the question of `fix approve`, and the answer that approves.
const QUESTION: &str = "[Enter] do nothing\r\n> ";
const YES: (&str, &str) = (QUESTION, "a\n");

/// A second plan of the tests.
const SECOND_PLAN: &str = "p1111111111111111";

/// A test folder with a socket path, the unencrypted test key `key`, the same key as `locked` with
/// [`PASSPHRASE`], and the folder `sigs` with its signatures of the two plans, as they come from
/// another machine.
struct Approve {
    dir: TempDir,
}

impl Approve {
    fn new() -> Approve {
        let dir = TempDir::new();
        let key = approver_key(7);
        write_key(&dir.path("key"), &key);
        let locked = key
            .encrypt(&mut rand::rng(), PASSPHRASE.as_bytes())
            .unwrap();
        write_key(&dir.path("locked"), &locked);
        let sigs = dir.path("sigs");
        fs::create_dir(&sigs).unwrap();
        for plan in [PLAN_ID, SECOND_PLAN] {
            let signature = key
                .sign("seawall-plan", HashAlg::Sha512, ssh_block(plan).as_bytes())
                .unwrap()
                .to_pem(LineEnding::LF)
                .unwrap();
            fs::write(sigs.join(format!("{plan}.plan.sig")), signature).unwrap();
        }
        Approve { dir }
    }

    /// The path of a file of the folder, as an argument.
    fn arg(&self, name: &str) -> String {
        self.dir.path(name).display().to_string()
    }

    /// Runs `seawall <words> --socket <fake gateway> <extra>` with `input` on standard input,
    /// and returns the output and the requests of the gateway.
    fn run(
        &self,
        words: &[&str],
        responses: Vec<String>,
        extra: &[&str],
        input: &str,
    ) -> (Output, Vec<Value>) {
        let socket = self.dir.path("gw.sock");
        let _ = fs::remove_file(&socket);
        let gateway = Gateway::start(&socket, responses);
        let mut args: Vec<&str> = words.to_vec();
        args.extend_from_slice(&["--socket", socket.to_str().unwrap()]);
        args.extend_from_slice(extra);
        let out = run_with_input(Command::new(BIN).args(&args), input);
        (out, gateway.requests())
    }

    /// `seawall fix approve <plans> --key <key> <extra>` under a pseudo-terminal, against a fake
    /// gateway with these responses: the output, the terminal's text and the requests.
    fn sign(
        &self,
        plans: &[&str],
        key: &str,
        extra: &[&str],
        responses: Vec<String>,
        terminal: Terminal<'_>,
    ) -> (Output, String, Vec<Value>) {
        let socket = self.arg("gw.sock");
        let _ = fs::remove_file(&socket);
        let gateway = Gateway::start(Path::new(&socket), responses);
        let key = self.arg(key);
        let mut args = vec!["fix", "approve"];
        args.extend_from_slice(plans);
        args.extend_from_slice(&["--socket", &socket, "--key", &key]);
        args.extend_from_slice(extra);
        let (out, text) = on_terminal(&args, terminal);
        (out, text, gateway.requests())
    }

    /// `seawall fix decline PLAN_ID` under a pseudo-terminal, against a fake gateway with these
    /// responses: the output, the terminal's text and the requests.
    fn decline(
        &self,
        responses: Vec<String>,
        terminal: Terminal<'_>,
    ) -> (Output, String, Vec<Value>) {
        let socket = self.arg("gw.sock");
        let _ = fs::remove_file(&socket);
        let gateway = Gateway::start(Path::new(&socket), responses);
        let args = ["fix", "decline", PLAN_ID, "--socket", &socket];
        let (out, text) = on_terminal(&args, terminal);
        (out, text, gateway.requests())
    }

    /// `fix approve PLAN_ID --signatures <sigs>` with the plan shown and this `fix_approve`
    /// response. Standard input is a pipe.
    fn approve(&self, response: String, extra: &[&str]) -> (Output, Vec<Value>) {
        let sigs = self.arg("sigs");
        let mut args = vec!["--signatures", sigs.as_str()];
        args.extend_from_slice(extra);
        self.run(
            &["fix", "approve", PLAN_ID],
            vec![show_response(&ssh_block(PLAN_ID)), response],
            &args,
            "",
        )
    }
}

/// Checks the two requests of an approval of PLAN_ID: `plan_show`, then `fix_approve` with the
/// signature of the block.
fn assert_approval_requests(requests: &[Value]) {
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[0], json!({"op": "plan_show", "plan_id": PLAN_ID}));
    assert_eq!(requests[1]["op"], "fix_approve");
    assert_eq!(requests[1]["plan_id"], PLAN_ID);
    assert_eq!(requests[1].as_object().unwrap().len(), 3);
    assert_signed(&ssh_block(PLAN_ID), &requests[1]["signature"], 7);
}

#[test]
fn fix_approve_applied() {
    let t = Approve::new();
    let response = run_response(
        "applied",
        json!([{"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null, "detail": "ok"}]),
    );
    let (out, requests) = t.approve(response.clone(), &[]);
    assert_approval_requests(&requests);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        format!(
            "{}plan: {PLAN_ID}\ntarget: web-1\nstate: applied\nhealth ssh_reconnect passed\nfingerprint: {FP2}\n",
            ssh_screen()
        )
    );
    // With --json, the screen goes to standard error, and standard output is the response.
    let (out, _) = t.approve(response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out), as_printed(&response));
    assert_eq!(stderr(&out), ssh_screen());
}

#[test]
fn fix_approve_reversed_after_a_failed_health_check() {
    let t = Approve::new();
    let response = run_response(
        "reversed",
        json!([
            {"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null},
            {"health": "tcp_connect", "argument": "8080", "passed": false, "reason": "connect_failed"},
        ]),
    );
    let (out, _) = t.approve(response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "{}plan: {PLAN_ID}\ntarget: web-1\nstate: reversed\nhealth ssh_reconnect passed\nhealth tcp_connect 8080 failed connect_failed\nfingerprint: {FP2}\n",
            ssh_screen()
        )
    );
    assert_eq!(
        stderr(&out),
        format!("seawall: fix approve: plan {PLAN_ID} ended reversed\n")
    );
    let (out, _) = t.approve(response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out), as_printed(&response));
}

#[test]
fn fix_approve_unknown() {
    let t = Approve::new();
    let (out, _) = t.approve(run_response("unknown", json!([])), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "{}plan: {PLAN_ID}\ntarget: web-1\nstate: unknown\nwhat to do: run seawall fix reverse {PLAN_ID} first. When that changes nothing, run seawall fix settle web-1\nfingerprint: {FP2}\n",
            ssh_screen()
        )
    );
    let ended = format!("seawall: fix approve: plan {PLAN_ID} ended unknown\n");
    assert_eq!(stderr(&out), ended);

    // The response that a unit test of the gateway builds.
    let file = include_str!("../../gateway/tests/support/fix_approve_unknown.json");
    let response: Value = serde_json::from_str(file).unwrap();
    assert_eq!(response["plan_id"], PLAN_ID);
    let fingerprint = response["fingerprint"].as_str().unwrap();
    let (out, _) = t.approve(response.to_string(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "{}plan: {PLAN_ID}\ntarget: web-1\nstate: unknown\nwhat to do: do the whole of \"Replace an earlier helper\" in helper/install.md on the target, with the steps of the way in. Then run seawall fix settle web-1. If this cannot be repaired, wait until 1970-01-12T13:52:41Z and then run the same command\nfingerprint: {fingerprint}\n",
            ssh_screen()
        )
    );
    assert_eq!(stderr(&out), ended);
    let (out, _) = t.approve(response.to_string(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out), as_printed(&response.to_string()));
}

#[test]
fn fix_approve_refusals() {
    let t = Approve::new();
    for reason in [
        "not_allowed",
        "stopped",
        "plan_expired",
        "signature_invalid",
        "key_unknown",
        "key_revoked",
        "key_not_yours",
        "approvers_file_invalid",
    ] {
        let response = format!(r#"{{"ok":false,"error":"{reason}","fingerprint":"{FP}"}}"#);
        let (out, requests) = t.approve(response.clone(), &[]);
        assert_approval_requests(&requests);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout(&out), format!("{}fingerprint: {FP}\n", ssh_screen()));
        assert_eq!(
            stderr(&out),
            format!("seawall: fix approve refused: {reason}\n")
        );
        let (out, _) = t.approve(response, &["--json"]);
        assert_eq!(
            json_of(&out),
            json!({"ok": false, "error": reason, "detail": null, "fingerprint": FP})
        );
    }
}

#[test]
fn fix_approve_record_failed_with_the_plan_state() {
    let t = Approve::new();
    let response =
        json!({"ok": false, "error": "record_failed", "plan_id": PLAN_ID, "state": "applied"})
            .to_string();
    let (out, _) = t.approve(response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "{}plan: {PLAN_ID}\nstate: applied\nfingerprint: unknown\n",
            ssh_screen()
        )
    );
    assert_eq!(
        stderr(&out),
        "seawall: fix approve refused: record_failed\n"
    );
    let (out, _) = t.approve(response, &["--json"]);
    assert_eq!(
        json_of(&out),
        json!({"ok": false, "error": "record_failed", "detail": null, "plan_id": PLAN_ID, "state": "applied", "fingerprint": null})
    );

    // A plan that ended `unknown`: the record first, then the target.
    let response = json!({"ok": false, "error": "record_failed", "plan_id": PLAN_ID, "state": "unknown", "reason": "unreachable", "wait_until": "2026-12-25T10:05:00Z"});
    let (out, _) = t.approve(response.to_string(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "{}plan: {PLAN_ID}\nstate: unknown\nwhat to do first: repair the write of the record, because the settlement of the plan must write its line\nwhat to do: repair the connection to the target. Then run seawall fix settle web-1\nfingerprint: unknown\n",
            ssh_screen()
        )
    );
    assert_eq!(
        stderr(&out),
        "seawall: fix approve refused: record_failed\n"
    );
}

#[test]
fn fix_approve_of_an_unknown_plan_signs_nothing() {
    let t = Approve::new();
    let sigs = t.arg("sigs");
    let (out, requests) = t.run(
        &["fix", "approve", PLAN_ID],
        vec![r#"{"ok":false,"error":"unknown_plan"}"#.into()],
        &["--signatures", &sigs],
        "",
    );
    assert_eq!(requests, [json!({"op": "plan_show", "plan_id": PLAN_ID})]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "fingerprint: unknown\n");
    assert_eq!(stderr(&out), "seawall: fix approve refused: unknown_plan\n");
}

#[test]
fn fix_approve_refuses_a_block_that_does_not_match() {
    let t = Approve::new();
    let sigs = t.arg("sigs");
    let block = ssh_block(PLAN_ID);
    let mut wrong_sha: Value = serde_json::from_str(&show_response(&block)).unwrap();
    wrong_sha["block_sha256"] = json!(hex_sha256(b"another block"));
    let other_plan = show_response(&ssh_block("p1111111111111111"));
    for response in [wrong_sha.to_string(), other_plan] {
        let (out, requests) = t.run(
            &["fix", "approve", PLAN_ID],
            vec![response],
            &["--signatures", &sigs, "--json"],
            "",
        );
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(out.status.code(), Some(1));
        let json = json_of(&out);
        assert_eq!(json["error"], "bad_response", "{json}");
    }
}

/// A key that `key create` made signs two plans after one typed passphrase.
#[test]
fn fix_approve_with_a_locked_key_asks_once_for_several_plans() {
    let t = Approve::new();
    let key = t.arg("enc");
    let out = run_with_input(
        Command::new(BIN).args(["key", "create", "--id", "test-approver", "--key", &key]),
        "test pass\ntest pass\n",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let applied = |plan: &str| {
        json!({"ok": true, "plan_id": plan, "target": "web-1", "state": "applied", "health": [], "fingerprint": FP2})
            .to_string()
    };
    let (out, terminal, requests) = t.sign(
        &[PLAN_ID, SECOND_PLAN],
        "enc",
        &["--json"],
        vec![
            show_response(&ssh_block(PLAN_ID)),
            show_response(&ssh_block(SECOND_PLAN)),
            applied(PLAN_ID),
            applied(SECOND_PLAN),
        ],
        (
            &Stdin::Terminal,
            &[YES, YES, ("Passphrase for ", "test pass\n")],
            &[],
        ),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(terminal.matches("Passphrase for ").count(), 1, "{terminal}");
    let ops: Vec<&str> = requests.iter().map(|r| r["op"].as_str().unwrap()).collect();
    assert_eq!(
        ops,
        ["plan_show", "plan_show", "fix_approve", "fix_approve"]
    );
    assert_eq!(requests[3]["plan_id"], SECOND_PLAN);
    let public = fs::read_to_string(format!("{key}.pub")).unwrap();
    let parsed = ssh_key::PublicKey::from_openssh(public.trim_end()).unwrap();
    for (n, plan) in [(2, PLAN_ID), (3, SECOND_PLAN)] {
        let sig = ssh_key::SshSig::from_pem(requests[n]["signature"].as_str().unwrap()).unwrap();
        parsed
            .verify("seawall-plan", ssh_block(plan).as_bytes(), &sig)
            .unwrap();
    }
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["plans"].as_array().unwrap().len(), 2);
    assert_eq!(json["not_sent"], json!([]));
    assert_eq!(json["fingerprint"], FP2);
}

/// The plan shown, and no answer for a `fix_approve`: the fake gateway fails on one.
fn shown_only() -> Vec<String> {
    vec![show_response(&ssh_block(PLAN_ID))]
}

/// Checks that the command ended with exit code 1 and this error, after `plan_show` alone.
fn assert_nothing_sent(out: &Output, requests: &[Value], error: &str) {
    assert_eq!(out.status.code(), Some(1), "{}", stderr(out));
    assert_eq!(requests, [json!({"op": "plan_show", "plan_id": PLAN_ID})]);
    let text = stderr(out);
    assert!(text.starts_with(&format!("seawall: {error}: ")), "{text}");
}

const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

/// The signers of `fix approve` that this machine has, as arguments.
#[track_caller]
fn signers() -> Vec<&'static [&'static str]> {
    if Path::new(SSH_KEYGEN).exists() {
        return vec![&[], &["--signer", "ssh-keygen"]];
    }
    skip::skip(&format!("{SSH_KEYGEN} is not on this machine"));
    vec![&[]]
}

/// The right passphrase on a pipe, with and without a controlling terminal: the command stops
/// before it asks the gateway for anything.
#[test]
fn fix_approve_refuses_a_passphrase_from_a_pipe() {
    let t = Approve::new();
    let key = t.arg("locked");
    let input = format!("{PASSPHRASE}\n");
    for signer in signers() {
        let mut args = vec!["--key", key.as_str()];
        args.extend_from_slice(signer);
        let (out, requests) = t.run(&["fix", "approve", PLAN_ID], vec![], &args, &input);
        let (with_terminal, terminal, more) = t.sign(
            &[PLAN_ID],
            "locked",
            signer,
            vec![],
            (&Stdin::Pipe(&input), &[], &[]),
        );
        assert_eq!(terminal, "", "a prompt");
        for (out, requests) in [(out, requests), (with_terminal, more)] {
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(requests, Vec::<Value>::new());
            let text = stderr(&out);
            assert!(text.starts_with("seawall: terminal_required: "), "{text}");
            assert_eq!(stdout(&out), "fingerprint: unknown\n");
        }
        args.push("--json");
        let (out, _) = t.run(&["fix", "approve", PLAN_ID], vec![], &args, &input);
        assert_eq!(json_of(&out)["error"], "terminal_required");
    }
}

#[test]
fn fix_approve_refuses_a_key_without_a_passphrase() {
    let t = Approve::new();
    for signer in signers() {
        let (out, terminal, requests) = t.sign(
            &[PLAN_ID],
            "key",
            signer,
            shown_only(),
            (&Stdin::Terminal, &[], &[]),
        );
        assert_nothing_sent(&out, &requests, "key_not_locked");
        assert_eq!(terminal, "", "a prompt");
        let text = stderr(&out);
        // With `--signer ssh-keygen`, the text names the resolved path.
        let key = if signer.is_empty() {
            t.dir.path("key")
        } else {
            fs::canonicalize(t.dir.path("key")).unwrap()
        };
        assert!(
            text.contains(&format!("ssh-keygen -p -f {}", key.display())),
            "{text}"
        );
        assert!(text.contains("hardware key"), "{text}");
    }
}

#[test]
fn fix_approve_with_a_wrong_passphrase_sends_nothing() {
    let t = Approve::new();
    let (out, _, requests) = t.sign(
        &[PLAN_ID],
        "locked",
        &[],
        shown_only(),
        (
            &Stdin::Terminal,
            &[YES, ("Passphrase for ", "wrong\n")],
            &[],
        ),
    );
    assert_nothing_sent(&out, &requests, "key_invalid");
}

/// Ctrl-C at the prompt: `rpassword` reads the byte and raises signal 2 itself.
#[test]
fn fix_approve_interrupted_at_the_prompt_sends_nothing() {
    let t = Approve::new();
    let (out, _, requests) = t.sign(
        &[PLAN_ID],
        "locked",
        &[],
        shown_only(),
        (&Stdin::Terminal, &[YES, ("Passphrase for ", "\u{3}")], &[]),
    );
    assert_eq!(out.status.signal(), Some(2), "{}", stderr(&out));
    assert_eq!(requests.len(), 1, "{requests:?}");
}

/// Standard input is a terminal, but the command has no controlling terminal, so `/dev/tty` does
/// not open and nobody can type.
#[test]
fn fix_approve_without_a_controlling_terminal_sends_nothing() {
    let t = Approve::new();
    let (out, terminal, requests) = t.sign(
        &[PLAN_ID],
        "locked",
        &[],
        vec![],
        (&Stdin::Foreign, &[], &[]),
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(requests, Vec::<Value>::new());
    let text = stderr(&out);
    assert!(text.starts_with("seawall: terminal_required: "), "{text}");
    assert_eq!(terminal, "", "a prompt");
}

/// The whole screen of each fix as a person sees it, from the real command. Enter then signs and
/// sends nothing, and standard output, which is no terminal here, has no part of the screen.
#[test]
fn fix_approve_shows_the_saved_screen() {
    let t = Approve::new();
    let port = ["5432", "10.0.0.0/8,2001:db8::/32"];
    for (step, args, guard, screen) in [
        (
            StepType::SshDisablePasswordLogin,
            &[][..],
            Some(300),
            SCREEN_SSH,
        ),
        (StepType::AccountLock, &["guest"], None, SCREEN_ACCOUNT),
        (
            StepType::FirewallRestrictPort,
            &port,
            Some(300),
            SCREEN_FIREWALL,
        ),
    ] {
        let (out, terminal, requests) = t.sign(
            &[PLAN_ID],
            "locked",
            &[],
            vec![show_response(&block_of(PLAN_ID, step, args, guard))],
            (&Stdin::Terminal, &[(QUESTION, "\n")], &[]),
        );
        // The last line feed is the echo of Enter. The file has no space at the end of a line.
        let printed = terminal.replace("\r\n", "\n").replace("\n> \n", "\n>\n");
        assert_eq!(printed, screen, "{step:?}");
        assert_nothing_sent(&out, &requests, "not_approved");
        assert_eq!(stdout(&out), "fingerprint: unknown\n");
    }
}

/// Every answer but `a` for each plan ends the command with nothing signed or sent.
#[test]
fn fix_approve_answers() {
    let t = Approve::new();
    let one = &[PLAN_ID][..];
    let two = &[PLAN_ID, SECOND_PLAN][..];
    let enter = (QUESTION, "\n");
    let shown = |plan: &str| show_response(&ssh_block(plan));
    // The answer `d` is in `an_answer_that_declines_sends_the_decline`.
    for (plans, steps, error) in [
        // The end of the input, alone and after a letter with no Enter.
        (one, &[(QUESTION, "\u{4}")][..], "not_approved"),
        (one, &[(QUESTION, "a\u{4}\u{4}")], "not_approved"),
        // Each of these asks again.
        (one, &[(QUESTION, "m\n"), enter], "not_approved"),
        (one, &[(QUESTION, "x\n"), enter], "not_approved"),
        (one, &[(QUESTION, "A\n"), enter], "not_approved"),
        // The second `a` comes before the second screen, so it is no answer to it.
        (two, &[(QUESTION, "a\na\n"), enter], "not_approved"),
    ] {
        let (out, terminal, requests) = t.sign(
            plans,
            "locked",
            &[],
            plans.iter().map(|plan| shown(plan)).collect(),
            (&Stdin::Terminal, steps, &[]),
        );
        let text = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{steps:?}: {text}");
        assert!(text.starts_with(&format!("seawall: {error}: ")), "{text}");
        assert!(text.contains(plans[plans.len() - 1]), "{text}");
        assert_eq!(stdout(&out), "fingerprint: unknown\n", "{steps:?}");
        assert!(
            requests.iter().all(|r| r["op"] == "plan_show"),
            "{steps:?}: {requests:?}"
        );
        assert_eq!(terminal.matches(QUESTION).count(), steps.len(), "{steps:?}");
        let block = PlanBlock::parse(ssh_block(PLAN_ID).as_bytes()).unwrap();
        let commands = ByHand::new(&block).unwrap().text();
        let printed = terminal.replace("\r\n", "\n").contains(&commands);
        assert_eq!(printed, steps[0].1 == "m\n", "{steps:?}");
    }

    let (out, _, requests) = t.sign(
        one,
        "locked",
        &[],
        shown_only(),
        (&Stdin::Terminal, &[(QUESTION, "\u{3}")], &[]),
    );
    assert_eq!(out.status.signal(), Some(2), "{}", stderr(&out));
    assert_eq!(requests.len(), 1, "{requests:?}");
}

/// The end of the question for the reason of a decline.
const WHY: &str = "Ctrl-C stops:\r\n> ";

/// The commands by hand of the declined plan PLAN_ID, whose digest the request has.
fn declined_commands() -> String {
    let block = PlanBlock::parse(ssh_block(PLAN_ID).as_bytes()).unwrap();
    ByHand::new(&block).unwrap().declined().text()
}

/// The request of a decline with this reason. Its digest is that of the commands on the terminal.
fn decline_request(reason: Value) -> Value {
    json!({
        "op": "fix_decline",
        "plan_id": PLAN_ID,
        "reason": reason,
        "commands_sha256": hex_sha256(declined_commands().as_bytes()),
    })
}

fn declined_response() -> String {
    json!({"ok": true, "plan_id": PLAN_ID, "target": "web-1", "state": "declined", "fingerprint": FP2})
        .to_string()
}

/// The text of the terminal with the line feeds of a file, and in one line for its sentences.
fn as_read(terminal: &str) -> (String, String) {
    let words = terminal.split_whitespace().collect::<Vec<_>>().join(" ");
    (terminal.replace("\r\n", "\n"), words)
}

const DECLINED: &str = "Declined. Seawall changed nothing on web-1 with this plan, and this plan can \
                        never run. The finding stays open until a check sees the new value.";

/// Each way through `fix decline`: what is typed, what the gateway answers after `plan_show`, the reason
/// that is sent, and the error of the command. The commands by hand come only after the confirmation,
/// because until then the plan can still run.
#[test]
fn fix_decline_asks_sends_and_then_prints_the_commands() {
    let t = Approve::new();
    let refused = |error: &str| json!({"ok": false, "error": error}).to_string();
    let long = format!("{}\n", "a".repeat(601));
    let ours = json!("ours, café");
    for (steps, answer, reason, error) in [
        (
            &[(WHY, "ours, café\n")][..],
            Some(declined_response()),
            ours.clone(),
            None,
        ),
        (&[(WHY, "\n")], Some(declined_response()), Value::Null, None),
        // Each of these asks again: too long, and a tab.
        (
            &[(WHY, &long), (WHY, "a\tb\n"), (WHY, "ours, café\n")],
            Some(declined_response()),
            ours.clone(),
            None,
        ),
        // A pasted text of several lines asks again, also when its first line is empty. Its last line
        // has no line feed.
        (
            &[
                (WHY, "\nours"),
                (WHY, "ours\nsystemctl restart sshd"),
                (WHY, "ours, café\n"),
            ],
            Some(declined_response()),
            ours,
            None,
        ),
        (
            &[(WHY, "ours\u{4}\u{4}")],
            None,
            Value::Null,
            Some("not_declined"),
        ),
        (
            &[(WHY, "\n")],
            Some(refused("not_allowed")),
            Value::Null,
            Some("not_allowed"),
        ),
        (
            &[(WHY, "\n")],
            Some(String::new()),
            Value::Null,
            Some("gateway_unreachable"),
        ),
        (
            &[(WHY, "\n")],
            Some(run_response("applied", json!([]))),
            Value::Null,
            Some("bad_response"),
        ),
    ] {
        let mut requests = vec![json!({"op": "plan_show", "plan_id": PLAN_ID})];
        requests.extend(answer.is_some().then(|| decline_request(reason)));
        let mut responses = shown_only();
        responses.extend(answer);
        let (out, terminal, got) = t.decline(responses, (&Stdin::Terminal, steps, &[]));
        let (text, words) = as_read(&terminal);
        assert_eq!(got, requests, "{steps:?}");
        assert!(text.starts_with(&format!("\n{}", ssh_screen())), "{text}");
        assert_eq!(terminal.matches(WHY).count(), steps.len(), "{steps:?}");
        let printed = text.contains(&declined_commands()) && words.contains(DECLINED);
        assert_eq!(printed, error.is_none(), "{steps:?}: {text}");
        assert_eq!(text.contains("BY HAND"), printed, "{steps:?}: {text}");
        match error {
            None => {
                assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
                let lines = format!(
                    "plan: {PLAN_ID}\ntarget: web-1\nstate: declined\nfingerprint: {FP2}\n"
                );
                assert_eq!(stdout(&out), lines);
            }
            Some(error) => {
                assert_eq!(out.status.code(), Some(1));
                let text = stderr(&out);
                assert!(text.starts_with(&format!("seawall: {error}: ")), "{text}");
            }
        }
    }
}

/// After a lost answer, a second run finds the plan declined: it asks and sends nothing, and gives the
/// same commands. `fix manual` gives them too.
#[test]
fn a_plan_that_is_declined_already_gets_its_commands_again() {
    let t = Approve::new();
    let mut shown: Value = serde_json::from_str(&shown_only()[0]).unwrap();
    shown["state"] = json!("declined");
    let responses = vec![shown.to_string()];
    let (out, terminal, requests) = t.decline(responses.clone(), (&Stdin::Terminal, &[], &[]));
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(requests.len(), 1, "{requests:?}");
    let (text, words) = as_read(&terminal);
    let already =
        format!("Plan {PLAN_ID} is declined already and can never run. This command sent nothing.");
    assert!(words.starts_with(&already), "{words}");
    assert!(text.ends_with(&declined_commands()), "{text}");
    assert!(!terminal.contains(WHY), "{terminal}");
    let (out, _) = t.run(&["fix", "manual", PLAN_ID], responses, &[], "");
    assert!(
        stdout(&out).starts_with(&declined_commands()),
        "{}",
        stdout(&out)
    );
}

#[test]
fn fix_decline_without_a_terminal_sends_nothing() {
    let t = Approve::new();
    for stdin in [Stdin::Pipe("ours\n"), Stdin::Foreign] {
        let (out, terminal, requests) = t.decline(vec![], (&stdin, &[], &[]));
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(requests, Vec::<Value>::new());
        let text = stderr(&out);
        assert!(text.starts_with("seawall: terminal_required: "), "{text}");
        assert_eq!(terminal, "", "a prompt");
    }
}

/// The `d` of the screen of `fix approve` declines at the gateway, and nothing is signed, also for the
/// plan that already had its `a`. A refusal ends the command in place of `declined`.
#[test]
fn an_answer_that_declines_sends_the_decline() {
    let t = Approve::new();
    let shown = |plan: &str| show_response(&ssh_block(plan));
    let refused = json!({"ok": false, "error": "plan_not_pending"}).to_string();
    let steps = &[YES, (QUESTION, "d\n"), (WHY, "ours\n")];
    for (answer, error) in [
        (declined_response(), "declined"),
        (refused, "plan_not_pending"),
    ] {
        let (out, terminal, requests) = t.sign(
            &[SECOND_PLAN, PLAN_ID],
            "locked",
            &["--json"],
            vec![shown(SECOND_PLAN), shown(PLAN_ID), answer],
            (&Stdin::Terminal, steps, &[]),
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(json_of(&out)["error"], error);
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(requests[2], decline_request(json!("ours")));
        let (text, words) = as_read(&terminal);
        let printed = text.ends_with(&declined_commands()) && words.contains(DECLINED);
        assert_eq!(printed, error == "declined", "{text}");
    }
}

/// Another approver applied the plan before: no card, no question and no file. `fix manual` still
/// prints its text, because the undo is in it.
#[test]
fn a_plan_that_is_not_pending_gets_no_card() {
    let t = Approve::new();
    let mut applied: Value = serde_json::from_str(&show_response(&ssh_block(PLAN_ID))).unwrap();
    applied["state"] = json!("applied");
    let applied = || vec![applied.to_string()];
    let (sigs, folder) = (t.arg("sigs"), t.arg("plans"));
    let refused = |(out, requests): (Output, Vec<Value>)| {
        assert_nothing_sent(&out, &requests, "plan_not_pending");
        assert_eq!(stdout(&out), "fingerprint: unknown\n");
        assert!(stderr(&out).contains("applied"), "{}", stderr(&out));
    };
    let export = ["fix", "export", PLAN_ID];
    refused(t.run(&export, applied(), &["--out", &folder], ""));
    assert!(!Path::new(&folder).exists());
    let approve = ["fix", "approve", PLAN_ID];
    refused(t.run(&approve, applied(), &["--signatures", &sigs], ""));
    let terminal = (&Stdin::Terminal, &[][..], &[][..]);
    let (out, terminal, requests) = t.sign(&[PLAN_ID], "locked", &[], applied(), terminal);
    assert_eq!(terminal, "");
    refused((out, requests));
    let (out, _) = t.run(&["fix", "manual", PLAN_ID], applied(), &[], "");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

/// A `.pub` file names a key that an ssh-agent holds, and is no private key.
#[test]
fn fix_approve_refuses_a_public_key_file() {
    let t = Approve::new();
    for signer in signers() {
        let (out, _, requests) = t.sign(
            &[PLAN_ID],
            "locked.pub",
            signer,
            shown_only(),
            (&Stdin::Terminal, &[], &[]),
        );
        assert_nothing_sent(&out, &requests, "key_invalid");
    }
}

#[test]
fn fix_approve_stops_at_the_first_plan_that_is_not_applied() {
    let t = Approve::new();
    let sigs = t.arg("sigs");
    let second = SECOND_PLAN;
    let (out, requests) = t.run(
        &["fix", "approve", PLAN_ID, second],
        vec![
            show_response(&ssh_block(PLAN_ID)),
            show_response(&ssh_block(second)),
            run_response("reversed", json!([])),
        ],
        &["--signatures", &sigs],
        "",
    );
    assert_eq!(requests.len(), 3);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("state: reversed\n"), "{text}");
    assert!(
        text.ends_with(&format!("plan: {second} not sent\nfingerprint: {FP2}\n")),
        "{text}"
    );
    assert_eq!(
        stderr(&out),
        format!("seawall: fix approve: plan {PLAN_ID} ended reversed\n")
    );
}

#[test]
fn fix_approve_with_signatures_from_a_folder() {
    let t = Approve::new();
    let folder = t.dir.path("other-sigs");
    fs::create_dir(&folder).unwrap();
    let block = ssh_block(PLAN_ID);
    let signature = approver_key(7)
        .sign("seawall-plan", HashAlg::Sha512, block.as_bytes())
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    let folder_arg = folder.display().to_string();
    // No signature file: nothing is sent after plan_show.
    let (out, requests) = t.run(
        &["fix", "approve", PLAN_ID],
        vec![show_response(&block)],
        &["--signatures", &folder_arg],
        "",
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).starts_with("seawall: signature_unreadable: "),
        "{}",
        stderr(&out)
    );
    fs::write(folder.join(format!("{PLAN_ID}.plan.sig")), &signature).unwrap();
    let (out, requests) = t.run(
        &["fix", "approve", PLAN_ID],
        vec![show_response(&block), run_response("applied", json!([]))],
        &["--signatures", &folder_arg],
        "",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_approval_requests(&requests);
}

const SSH_KEYGEN_PROMPT: &str = "Enter passphrase for ";

#[test]
fn fix_approve_with_ssh_keygen() {
    if signers().len() == 1 {
        return;
    }
    let t = Approve::new();
    let (out, _, requests) = t.sign(
        &[PLAN_ID],
        "locked",
        &["--signer", "ssh-keygen"],
        vec![
            show_response(&ssh_block(PLAN_ID)),
            run_response("applied", json!([])),
        ],
        (
            &Stdin::Terminal,
            &[YES, (SSH_KEYGEN_PROMPT, "test pass\n")],
            &[],
        ),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_approval_requests(&requests);
}

/// A key path that is a symbolic link: the key behind it signs, and is judged like any other.
#[test]
fn fix_approve_with_ssh_keygen_follows_a_linked_key() {
    if signers().len() == 1 {
        return;
    }
    let t = Approve::new();
    for (target, link) in [
        ("locked", "locked-link"),
        ("key", "open-link"),
        ("missing", "dangling-link"),
    ] {
        symlink(t.dir.path(target), t.dir.path(link)).unwrap();
    }
    let signer = &["--signer", "ssh-keygen"];
    let (out, _, requests) = t.sign(
        &[PLAN_ID],
        "locked-link",
        signer,
        vec![
            show_response(&ssh_block(PLAN_ID)),
            run_response("applied", json!([])),
        ],
        (
            &Stdin::Terminal,
            &[YES, (SSH_KEYGEN_PROMPT, "test pass\n")],
            &[],
        ),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_approval_requests(&requests);
    for (link, error) in [
        ("open-link", "key_not_locked"),
        ("dangling-link", "key_invalid"),
    ] {
        let (out, terminal, requests) = t.sign(
            &[PLAN_ID],
            link,
            signer,
            shown_only(),
            (&Stdin::Terminal, &[], &[]),
        );
        assert_nothing_sent(&out, &requests, error);
        assert_eq!(terminal, "", "a prompt");
    }
}

/// An ssh-agent of the test with one key, stopped on drop. It runs in the foreground, and drops
/// the key after 60 seconds, in case that the test process is killed.
struct SshAgent {
    child: Child,
    socket: String,
}

impl SshAgent {
    fn start(socket: String, key: &str) -> SshAgent {
        let child = Command::new("ssh-agent")
            .args(["-D", "-a", &socket, "-t", "60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("ssh-agent");
        let agent = SshAgent { child, socket };
        let start = std::time::Instant::now();
        loop {
            let added = Command::new("ssh-add")
                .arg(key)
                .env("SSH_AUTH_SOCK", &agent.socket)
                .stdin(Stdio::null())
                .output()
                .expect("ssh-add");
            if added.status.success() {
                return agent;
            }
            // Exit 2 says that no agent answers. The path of the socket is there before the agent
            // listens on it, so only an answer shows that the agent is ready.
            let waits = added.status.code() == Some(2)
                && start.elapsed() < std::time::Duration::from_secs(5);
            assert!(waits, "{}", stderr(&added));
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

impl Drop for SshAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `ssh-keygen` finds neither an ssh-agent that holds the key nor an askpass program that knows
/// the passphrase. The control shows that `ssh-keygen` alone signs through each of them.
#[test]
fn fix_approve_with_ssh_keygen_uses_no_agent_and_no_askpass() {
    if signers().len() == 1 {
        return;
    }
    let t = Approve::new();
    let agent = SshAgent::start(t.arg("agent.sock"), &t.arg("key"));
    let askpass = t.dir.path("askpass");
    script::write_script(&askpass, &format!("#!/bin/sh\necho '{PASSPHRASE}'\n"));
    let askpass = askpass.display().to_string();
    let doors: [&[(&str, &str)]; 2] = [
        &[("SSH_AUTH_SOCK", &agent.socket)],
        &[
            ("SSH_ASKPASS", &askpass),
            ("SSH_ASKPASS_REQUIRE", "force"),
            ("DISPLAY", ":0"),
        ],
    ];
    for (n, door) in doors.into_iter().enumerate() {
        let control = t.dir.path(&format!("control-{n}"));
        fs::write(&control, "a block\n").unwrap();
        let out = Command::new(SSH_KEYGEN)
            .args(["-Y", "sign", "-n", "seawall-plan", "-f", &t.arg("locked")])
            .arg(&control)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_ASKPASS")
            .envs(door.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{door:?}: {}", stderr(&out));

        let (out, _, requests) = t.sign(
            &[PLAN_ID],
            "locked",
            &["--signer", "ssh-keygen"],
            shown_only(),
            (
                &Stdin::Terminal,
                &[YES, (SSH_KEYGEN_PROMPT, "wrong\n")],
                door,
            ),
        );
        assert_eq!(out.status.code(), Some(1), "{door:?}: {}", stderr(&out));
        assert_eq!(requests.len(), 1, "{door:?}");
        assert!(
            stderr(&out).contains("seawall: signing_failed: "),
            "{door:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn fix_export_writes_each_block() {
    let t = Approve::new();
    let second = "p1111111111111111";
    let blocks = [
        ssh_block(PLAN_ID),
        block_of(second, StepType::AccountLock, &["guest"], None),
    ];
    let out_dir = t.dir.path("plans");
    let out_arg = out_dir.display().to_string();
    let (out, requests) = t.run(
        &["fix", "export", PLAN_ID, second],
        blocks.iter().map(|b| show_response(b)).collect(),
        &["--out", &out_arg],
        "",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        requests,
        [
            json!({"op": "plan_show", "plan_id": PLAN_ID}),
            json!({"op": "plan_show", "plan_id": second}),
        ]
    );
    assert_eq!(mode(&out_dir), 0o700);
    for (plan, block) in [PLAN_ID, second].iter().zip(&blocks) {
        let file = out_dir.join(format!("{plan}.plan"));
        assert_eq!(fs::read_to_string(&file).unwrap(), *block);
        assert_eq!(mode(&file), 0o644);
    }
    let text = stdout(&out);
    assert!(text.starts_with(ssh_screen()), "{text}");
    assert!(
        text.contains("\nStep          account_lock guest\n"),
        "{text}"
    );
    assert!(text.ends_with(&format!(
        "written: {}\nwritten: {}\nfingerprint: unknown\n",
        out_dir.join(format!("{PLAN_ID}.plan")).display(),
        out_dir.join(format!("{second}.plan")).display()
    )));
    // A second export refuses the files that exist and writes nothing.
    let (out, _) = t.run(
        &["fix", "export", PLAN_ID],
        vec![show_response(&blocks[0])],
        &["--out", &out_arg, "--json"],
        "",
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out)["error"], "export_failed");
}

/// `fix manual` sends one `plan_show` and prints the commands of `protocol::by_hand` for its block. A
/// refusal, and a guard delay that does not fit the step, give no commands.
#[test]
fn fix_manual_prints_the_commands() {
    let words = ["fix", "manual", PLAN_ID];
    let block = ssh_block(PLAN_ID);
    let by_hand = ByHand::new(&PlanBlock::parse(block.as_bytes()).unwrap()).unwrap();
    let (out, request) = ask_gateway(&words, show_response(&block), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(request, json!({"op": "plan_show", "plan_id": PLAN_ID}));
    let text = by_hand.text();
    assert_eq!(stdout(&out), format!("{text}fingerprint: unknown\n"));
    // The warning not to approve the plan stands before the first step, with its time and its target.
    let head = text.split("\n# 1. ").next().unwrap().replace('\n', " ");
    assert!(head.contains(&by_hand.warning), "{text}");
    let open = format!(
        "While nobody approves it, it stays open until {}.",
        by_hand.not_after
    );
    assert!(by_hand.warning.contains(&open), "{}", by_hand.warning);
    let waits = format!("no other fix for {}.", by_hand.target);
    assert!(by_hand.warning.contains(&waits), "{}", by_hand.warning);

    let (out, _) = ask_gateway(&words, show_response(&block), &["--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let printed = json_of(&out);
    let differences: Vec<&str> = by_hand.differences.iter().map(|d| d.sentence()).collect();
    for (name, value) in [
        ("plan_id", json!(by_hand.plan_id)),
        ("target", json!(by_hand.target)),
        ("title", json!(by_hand.title)),
        ("not_after", json!(by_hand.not_after)),
        ("warning", json!(by_hand.warning)),
        ("why", json!(by_hand.why)),
        ("worst_effect", json!(by_hand.worst_effect)),
        ("rights", json!(by_hand.rights)),
        ("differences", json!(differences)),
    ] {
        assert_eq!(printed[name], value, "{name}");
    }
    let parts = printed["parts"].as_array().unwrap();
    assert_eq!(parts.len(), by_hand.parts.len());
    for (printed, part) in parts.iter().zip(&by_hand.parts) {
        assert_eq!(printed["kind"], part.kind.word());
        assert_eq!(printed["number"], json!(part.number));
        assert_eq!(printed["sentences"], json!(part.sentences));
        assert_eq!(printed["commands"], json!(part.commands));
    }

    let unguarded = block_of(PLAN_ID, StepType::SshDisablePasswordLogin, &[], None);
    let guarded = block_of(PLAN_ID, StepType::AccountLock, &["guest"], Some(300));
    for (response, error) in [
        (
            json!({"ok": false, "error": "unknown_plan"}).to_string(),
            "unknown_plan",
        ),
        (show_response(&unguarded), "bad_response"),
        (show_response(&guarded), "bad_response"),
    ] {
        let (out, _) = ask_gateway(&words, response, &[]);
        assert_eq!(out.status.code(), Some(1), "{error}");
        assert_eq!(stdout(&out), "fingerprint: unknown\n");
        assert!(stderr(&out).contains(error), "{}", stderr(&out));
    }
}

/// Runs `seawall key <words> --key <dir>/<name>` with `input` on standard input.
fn key_command(words: &[&str], key: &Path, input: &str) -> Output {
    run_with_input(Command::new(BIN).args(words).arg("--key").arg(key), input)
}

#[test]
fn key_create_writes_an_encrypted_key_pair() {
    let dir = TempDir::new();
    let key = dir.path("keys/approver_ed25519");
    let out = key_command(
        &["key", "create", "--id", "alice-laptop"],
        &key,
        "pass word\npass word\n",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(mode(&dir.path("keys")), 0o700);
    assert_eq!(mode(&key), 0o600);
    let public_file = dir.path("keys/approver_ed25519.pub");
    assert_eq!(mode(&public_file), 0o644);
    let private = PrivateKey::from_openssh(fs::read(&key).unwrap()).unwrap();
    assert!(private.is_encrypted());
    let opened = private.decrypt("pass word").unwrap();
    assert_eq!(opened.algorithm(), Algorithm::Ed25519);
    assert_eq!(opened.comment().as_bytes(), b"alice-laptop");
    let public = fs::read_to_string(&public_file).unwrap();
    let words: Vec<&str> = public.trim_end().split(' ').collect();
    assert_eq!(words[0], "ssh-ed25519");
    assert_eq!(words[2], "alice-laptop");
    let user = id_of("-un");
    let line = format!("alice-laptop ssh-ed25519 {} {user}", words[1]);
    assert_eq!(
        stdout(&out),
        format!(
            "key: {}\npublic key: {}\napprover: {line}\nfingerprint: unknown\n",
            key.display(),
            public_file.display()
        )
    );

    let shown = key_command(&["key", "show", "--json"], &key, "");
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let json = json_of(&shown);
    assert_eq!(json["line"], line);
    assert_eq!(json["key_id"], "alice-laptop");
    assert_eq!(json["user"], user);
    assert_eq!(json["fingerprint"], Value::Null);

    // The key exists: nothing changes. The command ends without reading its input. The input is
    // more than a pipe holds, so its write always meets the closed pipe.
    let before = fs::read(&key).unwrap();
    let again = key_command(
        &["key", "create", "--id", "alice-laptop"],
        &key,
        &"a\n".repeat(64 * 1024),
    );
    assert_eq!(again.status.code(), Some(1), "{}", stderr(&again));
    assert!(
        stderr(&again).starts_with("seawall: key_exists: "),
        "{}",
        stderr(&again)
    );
    assert_eq!(fs::read(&key).unwrap(), before);
}

#[test]
fn key_create_refuses_an_empty_or_mismatched_passphrase() {
    let dir = TempDir::new();
    let key = dir.path("approver_ed25519");
    for (input, reason) in [
        ("\n\n", "passphrase_empty"),
        ("one\ntwo\n", "passphrase_mismatch"),
        ("one\n", "passphrase_unreadable"),
    ] {
        let out = key_command(&["key", "create", "--id", "a"], &key, input);
        assert_eq!(out.status.code(), Some(1), "{input:?}: {}", stderr(&out));
        assert!(
            stderr(&out).starts_with(&format!("seawall: {reason}: ")),
            "{}",
            stderr(&out)
        );
        assert!(!key.exists());
        assert!(!dir.path("approver_ed25519.pub").exists());
    }
}

#[test]
fn key_show_refuses_a_key_without_a_key_id() {
    let dir = TempDir::new();
    let key = dir.path("k");
    let mut other = approver_key(9);
    other.set_comment("alice@host");
    write_key(&key, &other);
    let out = key_command(&["key", "show"], &key, "");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).starts_with("seawall: key_invalid: "),
        "{}",
        stderr(&out)
    );
    let out = key_command(&["key", "show"], &dir.path("missing"), "");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).starts_with("seawall: key_invalid: "),
        "{}",
        stderr(&out)
    );
}

fn reverse_response(state: &str) -> String {
    json!({"ok": true, "plan_id": PLAN_ID, "target": "web-1", "state": state, "fingerprint": FP2})
        .to_string()
}

#[test]
fn fix_reverse_reversed() {
    let response = reverse_response("reversed");
    let (out, request) = ask_gateway(&["fix", "reverse", PLAN_ID], response.clone(), &[]);
    assert_eq!(request, json!({"op": "fix_reverse", "plan_id": PLAN_ID}));
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("plan: {PLAN_ID}\ntarget: web-1\nstate: reversed\nfingerprint: {FP2}\n")
    );
    let (out, _) = ask_gateway(&["fix", "reverse", PLAN_ID], response.clone(), &["--json"]);
    assert_eq!(json_of(&out), as_printed(&response));
}

#[test]
fn fix_reverse_reverse_failed() {
    let (out, _) = ask_gateway(
        &["fix", "reverse", PLAN_ID],
        reverse_response("reverse_failed"),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("state: reverse_failed\n"));
    assert_eq!(
        stderr(&out),
        format!("seawall: fix reverse: plan {PLAN_ID} ended reverse_failed\n")
    );
}

#[test]
fn fix_reverse_refusals() {
    for reason in ["not_allowed", "plan_not_applied"] {
        let response = format!(r#"{{"ok":false,"error":"{reason}","fingerprint":"{FP}"}}"#);
        let (out, _) = ask_gateway(&["fix", "reverse", PLAN_ID], response, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));
        assert_eq!(
            stderr(&out),
            format!("seawall: fix reverse refused: {reason}\n")
        );
    }
}

/// The response that a unit test of the gateway builds, then one with nothing to settle.
#[test]
fn fix_settle_sends_the_target_and_prints_the_plans() {
    let words = ["fix", "settle", "web-1"];
    let file = include_str!("../../gateway/tests/support/fix_settle.json");
    let response: Value = serde_json::from_str(file).unwrap();
    let response = response.to_string();
    let (out, request) = ask_gateway(&words, response.clone(), &[]);
    assert_eq!(request, json!({"op": "fix_settle", "target": "web-1"}));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "plan: {PLAN_ID}\ntarget: web-1\nstate: unknown\nwhat to do: repair the connection to the target. Then run seawall fix settle web-1\nfingerprint: {}\n",
            "cd".repeat(32)
        )
    );
    assert_eq!(
        stderr(&out),
        format!("seawall: fix settle: still unknown: {PLAN_ID}\n")
    );
    let (out, _) = ask_gateway(&words, response.clone(), &["--json"]);
    assert_eq!(json_of(&out), as_printed(&response));

    let nothing = json!({"ok": true, "target": "web-1", "plans": []}).to_string();
    let (out, _) = ask_gateway(&words, nothing, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "no plan of web-1 has an unknown end\nfingerprint: unknown\n"
    );
}

#[test]
fn stop_stops_the_gateway() {
    let response = format!(r#"{{"ok":true,"stopped":true,"fingerprint":"{FP}"}}"#);
    let (out, request) = ask_gateway(&["stop"], response.clone(), &[]);
    assert_eq!(request, json!({"op": "stop"}));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        format!("gateway: stopped\nfingerprint: {FP}\n")
    );
    let (out, _) = ask_gateway(&["stop"], response.clone(), &["--json"]);
    assert_eq!(json_of(&out), as_printed(&response));
}

#[test]
fn stop_record_failed() {
    let (out, _) = ask_gateway(
        &["stop"],
        r#"{"ok":false,"error":"record_failed"}"#.into(),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "fingerprint: unknown\n");
    assert_eq!(stderr(&out), "seawall: stop refused: record_failed\n");
}

#[test]
fn resume_and_its_refusal() {
    let response = format!(r#"{{"ok":true,"stopped":false,"fingerprint":"{FP}"}}"#);
    let (out, request) = ask_gateway(&["resume"], response.clone(), &[]);
    assert_eq!(request, json!({"op": "resume"}));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        format!("gateway: running\nfingerprint: {FP}\n")
    );
    let (out, _) = ask_gateway(&["--json", "resume"], response.clone(), &[]);
    assert_eq!(json_of(&out), as_printed(&response));

    let response = format!(r#"{{"ok":false,"error":"not_allowed","fingerprint":"{FP}"}}"#);
    let (out, _) = ask_gateway(&["resume"], response, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "seawall: resume refused: not_allowed\n");
    assert_eq!(last_line(&out), format!("fingerprint: {FP}"));
}

// ---- retest ----

/// The answer to `retest` that started a run over these targets.
fn retest_started(targets: &[&str], skipped: Value, skipped_checks: Value) -> Value {
    let targets: Vec<Value> = targets
        .iter()
        .map(|name| json!({"target": name, "profile": null}))
        .collect();
    json!({
        "ok": true, "corr": RUN, "targets": targets, "skipped": skipped,
        "skipped_checks": skipped_checks, "fingerprint": FP,
    })
}

/// The answers to `retest` and to the requests that follow its run, for a complete run with
/// these lines, which are sorted by target.
fn retest_run(lines: &[Value], skipped: Value, skipped_checks: Value) -> Vec<String> {
    let mut names: Vec<&str> = lines
        .iter()
        .map(|l| l["target"].as_str().unwrap())
        .collect();
    names.dedup();
    let mut items = Vec::new();
    let mut pages = Vec::new();
    for name in &names {
        let own: Vec<Value> = lines
            .iter()
            .filter(|l| l["target"] == *name)
            .cloned()
            .collect();
        let mut item = target_of(name, "-", &own);
        item["profile"] = Value::Null;
        pages.push(page("complete", &item, &own, 0, None).to_string());
        items.push(item);
    }
    let exit = u8::from(lines.iter().any(|l| l["state"] != "clean"));
    let mut responses = vec![
        retest_started(&names, skipped, skipped_checks).to_string(),
        run_status("complete", exit, items),
    ];
    responses.extend(pages);
    responses
}

/// The JSON of a complete re-test: the fingerprint is that of its last line.
fn retest_json(lines: &[Value], skipped: Value, skipped_checks: Value) -> Value {
    json!({
        "ok": true, "error": null, "detail": null, "lines": lines, "skipped": skipped,
        "skipped_checks": skipped_checks, "fingerprint": lines.last().unwrap()["fingerprint"],
    })
}

#[test]
fn retest_all_clean() {
    let lines = [check_entry(
        "web-1",
        Some("ssh-password-login"),
        "clean",
        None,
    )];
    let fp = entry_fp("web-1", Some("ssh-password-login"));
    let responses = retest_run(&lines, json!([]), json!([]));
    let (out, requests) = exchange(&["retest"], responses.clone());
    assert_eq!(
        requests,
        [
            json!({"op": "retest"}),
            status_request(None),
            status_request(Some("web-1")),
        ]
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("web-1 ssh-password-login clean\nfingerprint: {fp}\n")
    );
    let (out, _) = exchange(&["--json", "retest"], responses);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out), retest_json(&lines, json!([]), json!([])));
}

/// With nothing to check, the gateway starts no run.
#[test]
fn retest_with_nothing_to_check() {
    let response = json!({
        "ok": true, "corr": null, "targets": [], "skipped": ["web-9"], "skipped_checks": [],
        "fingerprint": FP2,
    });
    let (out, requests) = exchange(&["retest"], vec![response.to_string()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(requests, [json!({"op": "retest"})]);
    assert_eq!(
        stdout(&out),
        format!("skipped: web-9\nfingerprint: {FP2}\n")
    );
    let (out, _) = exchange(&["retest", "--json"], vec![response.to_string()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out),
        json!({
            "ok": true, "error": null, "detail": null, "lines": [], "skipped": ["web-9"],
            "skipped_checks": [], "fingerprint": FP2,
        })
    );
}

#[test]
fn retest_with_a_returned_finding() {
    let lines = [
        check_entry("web-1", Some("ssh-password-login"), "finding", None),
        check_entry("db-1", None, "check_failed", Some("unreachable")),
    ];
    let responses = retest_run(&lines, json!([]), json!([]));
    let (out, _) = exchange(&["retest"], responses.clone());
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 ssh-password-login finding\ndb-1 - check_failed unreachable\nfingerprint: {}\n",
            entry_fp("db-1", None)
        )
    );
    assert_eq!(stderr(&out), "");
    let (out, _) = exchange(&["retest", "--json"], responses);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out), retest_json(&lines, json!([]), json!([])));
}

#[test]
fn retest_with_only_a_human_only_finding() {
    let lines = [check_entry(
        "web-1",
        Some("package-below-fixed"),
        "finding",
        None,
    )];
    let responses = retest_run(&lines, json!([]), json!([]));
    let (out, _) = exchange(&["retest"], responses.clone());
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 package-below-fixed finding\nfingerprint: {}\n",
            entry_fp("web-1", Some("package-below-fixed"))
        )
    );
    let (out, _) = exchange(&["retest", "--json"], responses);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out), retest_json(&lines, json!([]), json!([])));
}

#[test]
fn retest_with_skipped_targets_and_checks() {
    let lines = [check_entry(
        "web-1",
        Some("ssh-password-login"),
        "clean",
        None,
    )];
    let skipped = json!(["web-9"]);
    let checks = json!([{"target": "web-1", "check": "removed-check"}]);
    let responses = retest_run(&lines, skipped.clone(), checks.clone());
    let (out, _) = exchange(&["retest"], responses.clone());
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 ssh-password-login clean\nskipped: web-9\nskipped check: web-1 removed-check\nfingerprint: {}\n",
            entry_fp("web-1", Some("ssh-password-login"))
        )
    );
    let (out, _) = exchange(&["retest", "--json"], responses);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out), retest_json(&lines, skipped, checks));
}

/// A re-test that did not end by itself prints what it has and names its run.
#[test]
fn retest_of_a_run_that_did_not_complete() {
    let lines = [check_entry("web-1", Some("a"), "clean", None)];
    let mut first = target_of("web-1", "-", &lines);
    let mut second = run_target("web-2", "-", "not_run", [0; 5], Value::Null);
    for item in [&mut first, &mut second] {
        item["profile"] = Value::Null;
    }
    for state in ["stopped", "interrupted"] {
        let responses = vec![
            retest_started(&["web-1", "web-2"], json!(["web-9"]), json!([])).to_string(),
            run_status(state, 1, vec![first.clone(), second.clone()]),
            page(state, &first, &lines, 0, None).to_string(),
        ];
        let (out, requests) = exchange(&["retest"], responses.clone());
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(requests.len(), 3);
        assert_eq!(
            stdout(&out),
            format!(
                "web-1 a clean\nskipped: web-9\nfingerprint: {}\n",
                entry_fp("web-1", Some("a"))
            )
        );
        assert_eq!(
            stderr(&out),
            format!("seawall: the run {RUN} is {state}: seawall status --run {RUN} shows it\n")
        );
        let (out, _) = exchange(&["retest", "--json"], responses);
        let mut expected = retest_json(&lines, json!(["web-9"]), json!([]));
        expected["corr"] = json!(RUN);
        expected["state"] = json!(state);
        assert_eq!(json_of(&out), expected);
    }
}

#[test]
fn retest_during_another_retest_names_its_run() {
    let response = json!({"ok": false, "error": "run_in_progress", "corr": RUN, "fingerprint": FP});
    let (out, _) = exchange(&["retest"], vec![response.to_string()]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        format!(
            "seawall: retest refused: run_in_progress: the run {RUN} is going. seawall status --run {RUN} follows it\n"
        )
    );
}

/// The gateway starts the re-test and then goes: the command names the run.
#[test]
fn retest_that_loses_the_gateway_names_the_run() {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let answer = retest_started(&["web-1"], json!(["web-9"]), json!([])).to_string();
    let gateway = fake_gateway(&socket, answer);
    let out = run(&["retest", "--json", "--socket", socket.to_str().unwrap()]);
    gateway.join().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "gateway_unreachable");
    assert_eq!(json["corr"], RUN);
    assert_eq!(json["state"], Value::Null);
    assert_eq!(json.get("skipped"), None);
}

#[test]
fn retest_refused() {
    let response = format!(r#"{{"ok":false,"error":"scope_file_invalid","fingerprint":"{FP}"}}"#);
    let (out, _) = ask_gateway(&["retest"], response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "seawall: retest refused: scope_file_invalid\n"
    );
    assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));
    let (out, _) = ask_gateway(&["retest"], response, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "scope_file_invalid");
    assert_eq!(json["detail"], Value::Null);
    assert_eq!(json["fingerprint"], FP);

    let (out, _) = ask_gateway(
        &["retest"],
        r#"{"ok":false,"error":"record_failed"}"#.into(),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "seawall: retest refused: record_failed\n");
    assert_eq!(stdout(&out), "fingerprint: unknown\n");
}

#[test]
fn retest_with_no_gateway() {
    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    let out = run(&["retest", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("gateway_unreachable"),
        "{}",
        stderr(&out)
    );
    assert_eq!(last_line(&out), "fingerprint: unknown");
    let out = run(&["retest", "--json", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "gateway_unreachable");
    assert_eq!(json["fingerprint"], Value::Null);
}

#[test]
fn retest_bad_response() {
    let started = |skipped, checks| retest_started(&["web-1"], skipped, checks);
    let without = |key: &str| {
        let mut answer = started(json!([]), json!([]));
        answer.as_object_mut().unwrap().remove(key);
        answer.to_string()
    };
    for response in [
        "not json".to_string(),
        without("corr"),
        without("targets"),
        without("skipped"),
        without("skipped_checks"),
        started(json!([1]), json!([])).to_string(),
        started(json!([]), json!([{"target": "web-1"}])).to_string(),
        started(json!([]), json!(["web-1"])).to_string(),
        // No run, and a target to check.
        {
            let mut answer = started(json!([]), json!([]));
            answer["corr"] = Value::Null;
            answer.to_string()
        },
        // The answer of an older gateway, which sent the results at once.
        json!({"ok": true, "lines": [], "skipped": [], "skipped_checks": [], "fingerprint": FP2})
            .to_string(),
    ] {
        let (out, _) = exchange(&["retest"], vec![response.clone()]);
        assert_eq!(out.status.code(), Some(1), "{response}");
        assert!(stderr(&out).contains("bad_response"), "{}", stderr(&out));
        assert_eq!(last_line(&out), "fingerprint: unknown");
        let (out, _) = exchange(&["retest", "--json"], vec![response.clone()]);
        let json = json_of(&out);
        assert_eq!(json["error"], "bad_response", "{response}");
        assert_eq!(json["fingerprint"], Value::Null);
    }
}

#[test]
fn status_counts_a_retest_line() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let mut writer = Writer::open(&record, 1 << 20).unwrap();
    for state in [State::Finding, State::Clean] {
        let line = check_event("web-1", "ssh-password-login", state, None);
        append_all(&mut writer, &complete_run("r1", &[line]));
    }
    let mut retest = check_event("web-1", "ssh-password-login", State::Finding, None);
    retest.action = Some("retest".into());
    let fp = writer.append(&retest).unwrap();
    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!("web-1 ssh-password-login finding\nfingerprint: {fp}\n")
    );
    let json = json_of(&status(&record, &["--json"]));
    assert_eq!(json["checks"][0]["state"], "finding");
    assert_eq!(json["checks"][0]["seq"], 7);
}

/// A server that only the re-test reached had no full check.
#[test]
fn status_of_a_record_with_only_retest_lines() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let mut writer = Writer::open(&record, 1 << 20).unwrap();
    let line = check_event("web-1", "package-below-fixed", State::Clean, None);
    let mut run = complete_run("r1", &[line]);
    for event in &mut run {
        event.action = Some("retest".into());
    }
    let fp = append_all(&mut writer, &run);
    drop(writer);
    let out = status(&record, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 - not_checked no_complete_run\nweb-1 package-below-fixed clean\nfingerprint: {fp}\n"
        )
    );
    let out = status(&record, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(
        json["checks"][0],
        json!({"target": "web-1", "check": null, "state": "not_checked", "reason": "no_complete_run", "seq": null, "time": null})
    );
    assert_eq!(json["checks"][1]["seq"], 2);
}

/// A target that has left the scope file is shown, and it does not count for the exit code.
#[test]
fn status_of_a_target_that_left_the_scope_file() {
    let dir = TempDir::new();
    let record = dir.path("record");
    let mut writer = Writer::open(&record, 1 << 20).unwrap();
    // web-1 is clean, old-1 left with a finding, and typo-1 never had a full check.
    let first = [
        check_event("old-1", "open-port", State::Finding, None),
        check_event("web-1", "open-port", State::Clean, None),
    ];
    append_all(&mut writer, &complete_run("r1", &first));
    let mut second = complete_run("r2", &[]);
    second[0].outputs["targets"] = json!(["typo-1"]);
    let fp = append_all(&mut writer, &second);
    drop(writer);
    let scope = dir.path("scope.toml");
    let scope_of = |names: &[&str]| {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let target = |name| {
            format!("[[target]]\nname = \"{name}\"\nhost = \"192.0.2.1\"\nhost_key = \"{key}\"\n")
        };
        fs::write(&scope, names.iter().map(target).collect::<String>()).unwrap();
    };
    let read = |extra: &[&str]| {
        let out = status(
            &record,
            &[&["--scope", scope.to_str().unwrap()], extra].concat(),
        );
        (out.status.code().unwrap(), stdout(&out), out)
    };

    scope_of(&["web-1"]);
    let (code, text, _) = read(&[]);
    assert_eq!(
        text,
        format!(
            "old-1 - not_checked not_in_scope\nold-1 open-port finding\ntypo-1 - not_checked not_in_scope\nweb-1 open-port clean\nfingerprint: {fp}\n"
        )
    );
    assert_eq!(code, 0);
    let (code, _, out) = read(&["--json"]);
    assert_eq!(code, 0);
    let json = json_of(&out);
    assert_eq!(json["scope_error"], Value::Null);
    assert_eq!(
        json["checks"][0],
        json!({"target": "old-1", "check": null, "state": "not_checked", "reason": "not_in_scope", "seq": null, "time": null})
    );

    // A target of the scope file counts.
    for name in ["old-1", "typo-1"] {
        scope_of(&["web-1", name]);
        assert_eq!(read(&[]).0, 1, "{name}");
    }

    // With a scope file that cannot be read, every target counts.
    fs::write(&scope, "not toml [[").unwrap();
    let (code, text, _) = read(&[]);
    assert_eq!(code, 1);
    assert!(
        text.contains("typo-1 - not_checked no_complete_run\n"),
        "{text}"
    );
    assert!(text.contains("\nscope file unreadable: "), "{text}");
    let (_, _, out) = read(&["--json"]);
    assert!(json_of(&out)["scope_error"].is_string());
}

// ---- advisories import and advisories status ----

const DATA_TIME: &str = "2026-12-20T00:00:00Z";
const NEWER_TIME: &str = "2026-12-22T00:00:00Z";
const SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";

/// Runs `seawall advisories <word>` as text and then with `--json`, each against a fake gateway
/// that answers one connection with each response. Each response must get its request: the import
/// first for `import`, and then the state. Both runs must have the same exit code. It returns the
/// output as text and the JSON.
fn advisories(word: &str, responses: &[&Value]) -> (Output, Value) {
    let ops: &[&str] = match word {
        "import" => &["advisories_import", "advisories_status"],
        _ => &["advisories_status"],
    };
    let expected: Vec<Value> = ops[..responses.len()]
        .iter()
        .map(|op| json!({"op": op}))
        .collect();
    let responses: Vec<String> = responses.iter().map(|r| r.to_string()).collect();
    let (text, requests) = exchange(&["advisories", word], responses.clone());
    assert_eq!(requests, expected);
    let (out, requests) = exchange(&["advisories", word, "--json"], responses);
    assert_eq!(requests, expected);
    assert_eq!(out.status.code(), text.status.code());
    assert_eq!(stderr(&out), "");
    (text, json_of(&out))
}

/// An accepted answer to either operation, as the gateway sends it when it wrote no line.
fn releases(entries: Vec<Value>) -> Value {
    json!({"ok": true, "releases": entries})
}

/// The state of a release with data.
fn data_state(release: &str, source: &str, age_hours: u64, stale: bool) -> Value {
    json!({
        "release": release, "source": source, "data_time": DATA_TIME, "age_hours": age_hours,
        "stale": stale, "entries": 2, "sha256": SHA,
    })
}

/// The state of a release without data.
fn no_data(release: &str) -> Value {
    json!({
        "release": release, "source": null, "data_time": null, "age_hours": null, "stale": null,
        "entries": null, "sha256": null,
    })
}

/// The entry of a release in the answer to an import, with data in use after it.
fn import_entry(release: &str, reason: Option<&str>, older_than: Option<&str>) -> Value {
    json!({
        "release": release, "imported": reason.is_none(), "reason": reason, "sha256": SHA,
        "data_time": DATA_TIME, "older_than": older_than, "entries": 2,
    })
}

/// The entry of a release that has no data after the import.
fn import_without_data(release: &str, reason: &str) -> Value {
    json!({
        "release": release, "imported": false, "reason": reason, "sha256": null,
        "data_time": null, "older_than": null, "entries": null,
    })
}

#[test]
fn advisories_status_fresh() {
    let state = releases(vec![
        data_state("debian-13", "feed", 5, false),
        data_state("ubuntu-24.04", "kept_copy", 30, false),
    ]);
    let (out, json) = advisories("status", &[&state]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        "debian-13 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
         ubuntu-24.04 fresh source=kept_copy data_time=2026-12-20T00:00:00Z age_hours=30\n\
         fingerprint: unknown\n"
    );
    assert_eq!(
        json,
        json!({
            "ok": true, "error": null, "detail": null, "releases": state["releases"],
            "fingerprint": null,
        })
    );
}

#[test]
fn advisories_status_old() {
    let state = releases(vec![
        data_state("debian-13", "feed", 544, true),
        data_state("ubuntu-24.04", "feed", 5, false),
    ]);
    let (out, json) = advisories("status", &[&state]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        "debian-13 stale source=feed data_time=2026-12-20T00:00:00Z age_hours=544\n\
         ubuntu-24.04 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
         fingerprint: unknown\n"
    );
    assert_eq!(json["ok"], true);
    assert_eq!(json["error"], Value::Null);
    assert_eq!(json["releases"], state["releases"]);
}

#[test]
fn advisories_status_missing() {
    let state = releases(vec![
        data_state("debian-13", "feed", 5, false),
        no_data("ubuntu-20.04"),
    ]);
    let (out, json) = advisories("status", &[&state]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        "debian-13 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
         ubuntu-20.04 missing source=- data_time=- age_hours=-\n\
         fingerprint: unknown\n"
    );
    assert_eq!(json["ok"], true);
    assert_eq!(json["releases"], state["releases"]);
}

#[test]
fn advisories_import_fresh() {
    let mut answer = releases(vec![import_entry("debian-13", None, None)]);
    answer["fingerprint"] = json!(FP);
    let state = releases(vec![data_state("debian-13", "feed", 5, false)]);
    let (out, json) = advisories("import", &[&answer, &state]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        format!(
            "debian-13 import imported\n\
             debian-13 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
             fingerprint: {FP}\n"
        )
    );
    assert_eq!(
        json,
        json!({
            "ok": true, "error": null, "detail": null, "imports": answer["releases"],
            "releases": state["releases"], "fingerprint": FP,
        })
    );
}

/// An import that writes no line has no fingerprint. The same data with an earlier time is a step
/// back that the gateway names, also without new data.
#[test]
fn advisories_import_unchanged() {
    let answer = releases(vec![
        import_entry("debian-13", Some("unchanged"), None),
        import_entry("ubuntu-24.04", Some("unchanged"), Some(NEWER_TIME)),
    ]);
    let state = releases(vec![
        data_state("debian-13", "feed", 5, false),
        data_state("ubuntu-24.04", "feed", 5, false),
    ]);
    let (out, json) = advisories("import", &[&answer, &state]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        "debian-13 import unchanged\n\
         ubuntu-24.04 import unchanged older_than=2026-12-22T00:00:00Z\n\
         debian-13 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
         ubuntu-24.04 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
         fingerprint: unknown\n"
    );
    assert_eq!(json["imports"], answer["releases"]);
    assert_eq!(json["fingerprint"], Value::Null);
}

#[test]
fn advisories_import_old() {
    let mut answer = releases(vec![import_entry("debian-13", None, Some(NEWER_TIME))]);
    answer["fingerprint"] = json!(FP);
    let state = releases(vec![data_state("debian-13", "feed", 200, true)]);
    let (out, json) = advisories("import", &[&answer, &state]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        format!(
            "debian-13 import imported older_than=2026-12-22T00:00:00Z\n\
             debian-13 stale source=feed data_time=2026-12-20T00:00:00Z age_hours=200\n\
             fingerprint: {FP}\n"
        )
    );
    assert_eq!(json["ok"], true);
    assert_eq!(json["imports"], answer["releases"]);
    assert_eq!(json["releases"], state["releases"]);
}

/// An import that finds no data leaves the data in use, which decides the exit code.
#[test]
fn advisories_import_missing() {
    let answer = releases(vec![import_without_data("debian-13", "no_advisory_data")]);
    let state = releases(vec![no_data("debian-13")]);
    let (out, json) = advisories("import", &[&answer, &state]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        "debian-13 import no_advisory_data\n\
         debian-13 missing source=- data_time=- age_hours=-\n\
         fingerprint: unknown\n"
    );
    assert_eq!(json["ok"], true);
    assert_eq!(json["imports"], answer["releases"]);
    assert_eq!(json["releases"], state["releases"]);

    let answer = releases(vec![import_entry(
        "debian-13",
        Some("no_advisory_data"),
        None,
    )]);
    let state = releases(vec![data_state("debian-13", "kept_copy", 30, false)]);
    let (out, json) = advisories("import", &[&answer, &state]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        "debian-13 import no_advisory_data\n\
         debian-13 fresh source=kept_copy data_time=2026-12-20T00:00:00Z age_hours=30\n\
         fingerprint: unknown\n"
    );
    assert_eq!(json["imports"], answer["releases"]);
}

/// Refused data leaves the data in use, which decides the exit code.
#[test]
fn advisories_import_refused_data() {
    let refused = import_entry("debian-13", Some("advisory_parse_failed"), None);
    for (entry, state, line, code) in [
        (
            refused.clone(),
            data_state("debian-13", "feed", 5, false),
            "fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5",
            0,
        ),
        (
            refused,
            data_state("debian-13", "feed", 200, true),
            "stale source=feed data_time=2026-12-20T00:00:00Z age_hours=200",
            1,
        ),
        (
            import_without_data("debian-13", "advisory_parse_failed"),
            no_data("debian-13"),
            "missing source=- data_time=- age_hours=-",
            1,
        ),
    ] {
        let mut answer = releases(vec![entry]);
        answer["fingerprint"] = json!(FP);
        let state = releases(vec![state]);
        let (out, json) = advisories("import", &[&answer, &state]);
        assert_eq!(out.status.code(), Some(code), "{line}");
        assert_eq!(stderr(&out), "");
        assert_eq!(
            stdout(&out),
            format!(
                "debian-13 import advisory_parse_failed\ndebian-13 {line}\nfingerprint: {FP}\n"
            )
        );
        assert_eq!(json["ok"], true);
        assert_eq!(json["imports"], answer["releases"]);
        assert_eq!(json["releases"], state["releases"]);
        assert_eq!(json["fingerprint"], FP);
    }
}

/// The configuration can change between the two requests. The state is the newer answer.
#[test]
fn advisories_import_takes_the_exit_code_from_the_state() {
    let answer = releases(vec![import_entry("debian-13", None, None)]);
    let state = releases(vec![
        data_state("debian-13", "feed", 5, false),
        no_data("ubuntu-26.04"),
    ]);
    let (out, json) = advisories("import", &[&answer, &state]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        "debian-13 import imported\n\
         debian-13 fresh source=feed data_time=2026-12-20T00:00:00Z age_hours=5\n\
         ubuntu-26.04 missing source=- data_time=- age_hours=-\n\
         fingerprint: unknown\n"
    );
    assert_eq!(json["imports"], answer["releases"]);
    assert_eq!(json["releases"], state["releases"]);
}

const STATE_UNKNOWN: &str =
    "seawall: the import ended, and then the state of the data is not known: ";

/// The import is done when the request for the state fails, so its result stays.
#[test]
fn advisories_import_without_its_state() {
    let mut answer = releases(vec![import_entry("debian-13", None, None)]);
    answer["fingerprint"] = json!(FP);
    let mut unknown_source = releases(vec![data_state("debian-13", "download", 5, false)]);
    unknown_source["fingerprint"] = json!(FP2);
    for (second, error, reason, fingerprint) in [
        (
            json!({"ok": false, "error": "config_invalid", "fingerprint": FP2}),
            "config_invalid",
            "advisories status refused: config_invalid\n",
            FP2,
        ),
        (
            json!({"ok": false, "error": "record_failed"}),
            "record_failed",
            "advisories status refused: record_failed\n",
            FP,
        ),
        (
            unknown_source,
            "bad_response",
            "bad_response: a release of the state has no valid source\n",
            FP,
        ),
    ] {
        let (out, json) = advisories("import", &[&answer, &second]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stderr(&out), format!("{STATE_UNKNOWN}{reason}"));
        assert_eq!(
            stdout(&out),
            format!("debian-13 import imported\nfingerprint: {fingerprint}\n")
        );
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"], error);
        assert_eq!(json["imports"], answer["releases"]);
        assert_eq!(json.get("releases"), Some(&Value::Null));
        assert_eq!(json["fingerprint"], fingerprint);
    }

    // The gateway is gone after the import.
    let import = |extra: &[&str]| {
        let dir = TempDir::new();
        let socket = dir.path("gw.sock");
        let gateway = fake_gateway(&socket, answer.to_string());
        let mut args = vec!["advisories", "import", "--socket", socket.to_str().unwrap()];
        args.extend_from_slice(extra);
        let out = run(&args);
        assert_eq!(gateway.join().unwrap(), "{\"op\":\"advisories_import\"}\n");
        assert_eq!(out.status.code(), Some(1));
        out
    };
    let out = import(&[]);
    let start = format!("{STATE_UNKNOWN}gateway_unreachable: ");
    assert!(stderr(&out).starts_with(&start), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("debian-13 import imported\nfingerprint: {FP}\n")
    );
    let json = json_of(&import(&["--json"]));
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"], "gateway_unreachable");
    assert!(json["detail"].is_string());
    assert_eq!(json["imports"], answer["releases"]);
    assert_eq!(json.get("releases"), Some(&Value::Null));
    assert_eq!(json["fingerprint"], FP);
}

/// A refused import asks for no state: the fake gateway has one response, and gets one request.
#[test]
fn advisories_refused() {
    for word in ["import", "status"] {
        let refusal = json!({"ok": false, "error": "config_invalid", "fingerprint": FP});
        let (out, json) = advisories(word, &[&refusal]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            stderr(&out),
            format!("seawall: advisories {word} refused: config_invalid\n")
        );
        assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));
        assert_eq!(
            json,
            json!({"ok": false, "error": "config_invalid", "detail": null, "fingerprint": FP})
        );

        let refusal = json!({"ok": false, "error": "record_failed"});
        let (out, json) = advisories(word, &[&refusal]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            stderr(&out),
            format!("seawall: advisories {word} refused: record_failed\n")
        );
        assert_eq!(stdout(&out), "fingerprint: unknown\n");
        assert_eq!(json["error"], "record_failed");
        assert_eq!(json["fingerprint"], Value::Null);
    }
}

#[test]
fn advisories_with_no_gateway() {
    let dir = TempDir::new();
    let socket = dir.path("none.sock");
    for word in ["import", "status"] {
        let args = ["advisories", word, "--socket", socket.to_str().unwrap()];
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1));
        let start = "seawall: gateway_unreachable: cannot connect to ";
        assert!(stderr(&out).starts_with(start), "{}", stderr(&out));
        assert_eq!(stdout(&out), "fingerprint: unknown\n");
        let out = run(&[&args[..], &["--json"]].concat());
        assert_eq!(out.status.code(), Some(1));
        let json = json_of(&out);
        assert_eq!(json["error"], "gateway_unreachable");
        assert_eq!(json["fingerprint"], Value::Null);
    }
}

/// A malformed answer to the first request. `exchange` returns the one request that each command
/// sent, so `import` asks for no state after it.
#[test]
fn advisories_bad_response() {
    let no_releases = json!({"ok": true}).to_string();
    let empty = releases(vec![]).to_string();
    let with_fingerprint = |entry: Value| {
        let mut answer = releases(vec![entry]);
        answer["fingerprint"] = json!("ABCD");
        answer.to_string()
    };
    let import = import_entry("debian-13", None, None);
    let state = data_state("debian-13", "feed", 5, false);
    let unknown_reason = import_entry("debian-13", Some("skipped"), None);
    let unknown_source = data_state("debian-13", "download", 5, false);
    for (word, bad_fingerprint, unknown) in [
        ("import", with_fingerprint(import), unknown_reason),
        ("status", with_fingerprint(state), unknown_source),
    ] {
        for response in [
            "not json".to_string(),
            no_releases.clone(),
            empty.clone(),
            bad_fingerprint,
            releases(vec![unknown]).to_string(),
        ] {
            let (out, requests) = exchange(&["advisories", word], vec![response.clone()]);
            assert_eq!(out.status.code(), Some(1), "{response}");
            assert_eq!(requests, [json!({"op": format!("advisories_{word}")})]);
            let start = "seawall: bad_response: ";
            assert!(stderr(&out).starts_with(start), "{}", stderr(&out));
            assert_eq!(stdout(&out), "fingerprint: unknown\n");
            let words = ["advisories", word, "--json"];
            let (out, requests) = exchange(&words, vec![response.clone()]);
            assert_eq!(out.status.code(), Some(1), "{response}");
            assert_eq!(requests.len(), 1);
            let json = json_of(&out);
            assert_eq!(json["error"], "bad_response", "{response}");
            assert_eq!(json["fingerprint"], Value::Null);
        }
    }
}

// ---- uninstall ----

/// A stub of a system command that logs its name and arguments to `$STUB_LOG`, one line per
/// call, and fails when `$STUB_FAIL` names it. The stub `userdel` removes the user from the fake
/// `etc/passwd` under its `--root`, and its group from `etc/group` when `$USERGROUPS` is `yes`.
/// The stub `groupdel` removes the group from `etc/group`. The stub `systemctl` copies the file
/// `$STUB_LATER` over `$STUB_RECORD` when it stops the gateway, as if the gateway had appended lines
/// until then. When it stops the download, it writes a file to the feed folder, as a run that still goes
/// on can. It refuses `reset-failed`, as systemd does for a unit that is not loaded. The stub `chown`
/// changes nothing.
const STUB: &str = r#"#!/bin/sh
name=$(basename "$0")
printf '%s' "$name" >> "$STUB_LOG"
for a in "$@"; do printf ' %s' "$a" >> "$STUB_LOG"; done
echo >> "$STUB_LOG"
if [ "${STUB_FAIL:-}" = "$name" ]; then
  echo "$name: stub failure" >&2
  exit 1
fi
drop() {
  grep -v "^$2:" "$1" > "$1.new"
  mv "$1.new" "$1"
}
case "$name" in
  userdel)
    drop "$2/etc/passwd" "$3"
    if [ "${USERGROUPS:-}" = yes ]; then drop "$2/etc/group" "$3"; fi
    ;;
  groupdel) drop "$2/etc/group" "$3" ;;
  systemctl)
    if [ -n "${STUB_LATER:-}" ] && [ "$3" = seawall-gatewayd.service ]; then
      cp "$STUB_LATER" "$STUB_RECORD"
    fi
    if [ "$*" = "stop seawall-fetch.service" ]; then
      feed=$(dirname "$0")/../root/var/lib/seawall-feed
      mkdir -p "$feed" && echo x > "$feed/download.new"
    fi
    if [ "$1" = reset-failed ]; then
      echo "Unit $2 not loaded." >&2
      exit 1
    fi
    ;;
esac
exit 0
"#;

/// The items of an installation under a temporary root, with stubs first on `PATH`.
struct Installed {
    /// Removed on drop.
    _dir: TempDir,
    root: PathBuf,
    stubs: PathBuf,
    log: PathBuf,
}

const UNITS: [&str; 7] = [
    "etc/systemd/system/seawall-fetch.timer",
    "etc/systemd/system/seawall-fetch.service",
    "etc/systemd/system/seawall-retest.timer",
    "etc/systemd/system/seawall-retest.service",
    "etc/systemd/system/seawall-gatewayd.service",
    "etc/systemd/system/seawall-lookupd.service",
    "etc/systemd/system/seawall-executord.service",
];
/// The folders of the security data, which go with their files.
const ADVISORIES: [&str; 2] = ["var/lib/seawall-feed", "var/lib/seawall/advisories"];
const PROGRAMS: [&str; 5] = [
    "usr/local/bin/seawall-fetch",
    "usr/local/bin/seawall-gatewayd",
    "usr/local/bin/seawall-lookupd",
    "usr/local/bin/seawall-executord",
    "usr/local/bin/seawall",
];
const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh
seawall-gw:x:990:990:Seawall gateway:/var/lib/seawall:/usr/sbin/nologin
seawall-exec:x:991:991:Seawall executor:/var/lib/seawall:/usr/sbin/nologin
seawall-retest:x:992:992:Seawall re-test:/var/lib/seawall:/usr/sbin/nologin
seawall-lookup:x:995:995:Seawall lookup:/:/usr/sbin/nologin
seawall-feed:x:996:996:Seawall advisory fetcher:/var/lib/seawall-feed:/usr/sbin/nologin
alice:x:1000:1000::/home/alice:/bin/sh
";
const GROUP: &str = "root:x:0:
seawall-gw:x:990:
seawall-exec:x:991:
seawall-retest:x:992:
seawall-lookup:x:995:seawall-gw
seawall-feed:x:996:seawall-gw
seawall-operators:x:993:alice,seawall-retest
seawall-approvers:x:994:alice
alice:x:1000:
";

impl Installed {
    fn new() -> Installed {
        let dir = TempDir::new();
        let root = dir.path("root");
        let stubs = dir.path("stubs");
        fs::create_dir_all(&stubs).unwrap();
        for name in ["systemctl", "chown", "userdel", "groupdel"] {
            let path = stubs.join(name);
            script::write_script(&path, STUB);
        }
        let log = dir.path("log");
        fs::write(&log, "").unwrap();
        let t = Installed {
            _dir: dir,
            root,
            stubs,
            log,
        };
        for file in UNITS.iter().chain(&PROGRAMS).chain(&[
            "etc/seawall/installation",
            "etc/seawall/config.toml",
            "var/lib/seawall/keys/gw/read",
            "var/lib/seawall/keys/exec/write",
            "var/lib/seawall/keys/read.pub",
            "etc/sysusers.d/seawall.conf",
            "var/lib/seawall-feed/generations/20261223T040000Z/meta.json",
            "var/lib/seawall/advisories/debian-13.meta.json",
        ]) {
            t.write(file, "x\n");
        }
        t.write("etc/passwd", PASSWD);
        t.write("etc/group", GROUP);
        t.write(
            "etc/seawall/scope.toml",
            "[[target]]\nname = \"web-1\"\nhost = \"192.0.2.10\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"\n\n[[target]]\nname = \"db-1\"\nhost = \"192.0.2.11\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"\n",
        );
        t
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Writes a record with two `placed` lines and the `removed` line of one, and returns its
    /// fingerprint.
    fn record(&self) -> String {
        let mut writer = Writer::open(self.path("var/lib/seawall/record"), 1 << 20).unwrap();
        let mut fp = String::new();
        for (kind, corr) in [
            (Kind::Placed, "p1"),
            (Kind::Placed, "p2"),
            (Kind::Removed, "p1"),
        ] {
            let mut event = event(1);
            event.kind = kind;
            event.corr = Some(corr.into());
            event.action = Some("apply".into());
            event.outputs = json!({"saved_state": corr});
            event.state = None;
            fp = writer.append(&event).unwrap();
        }
        fp
    }

    /// Runs `seawall uninstall --root <root>` with the stubs first on `PATH`.
    fn run(&self, extra: &[&str], env: &[(&str, &str)]) -> Output {
        let path = format!(
            "{}:{}",
            self.stubs.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new(BIN);
        command
            .arg("uninstall")
            .arg("--root")
            .arg(&self.root)
            .args(extra)
            .env("PATH", path)
            .env("STUB_LOG", &self.log)
            .env_remove("STUB_FAIL")
            .env_remove("STUB_LATER")
            .env_remove("USERGROUPS");
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().unwrap()
    }

    /// The logged commands since the last call, with the root shown as `<root>`.
    fn commands(&self) -> Vec<String> {
        let text = fs::read_to_string(&self.log).unwrap();
        fs::write(&self.log, "").unwrap();
        let root = self.root.display().to_string();
        text.lines().map(|l| l.replace(&root, "<root>")).collect()
    }

    /// The output lines with the root shown as `<root>`.
    fn lines(&self, out: &Output) -> Vec<String> {
        let root = self.root.display().to_string();
        stdout(out)
            .lines()
            .map(|l| l.replace(&root, "<root>"))
            .collect()
    }
}

/// The lines after the removed items: the kept record, the target names and the target
/// commands, without the fingerprint line.
fn uninstall_tail(owner_root: bool, placed: &[&str], targets: &[&str]) -> Vec<String> {
    let mut lines = vec![if owner_root {
        "kept <root>/var/lib/seawall/record owner root".to_string()
    } else {
        "kept <root>/var/lib/seawall/record".to_string()
    }];
    lines.push(
        "the record stays so that it can be checked without the tool: copy it off this machine \
         first, then remove it by hand with rm -rf <root>/var/lib/seawall/record"
            .into(),
    );
    lines.extend(placed.iter().map(|p| p.to_string()));
    lines.extend(targets.iter().map(|t| format!("target: {t}")));
    lines.extend(
        [
            "for name in fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall; do systemctl disable --now seawall-$name.socket; done",
            "while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-fix-*@*.service' | grep -q .; do sleep 1; done",
            "/usr/local/sbin/seawall-helper inspect pending",
            "systemctl --no-pager --full list-timers 'seawall-reverse-*' 'seawall-undo-ssh@*' 'seawall-undo-firewall@*'",
            "# Undo each listed plan that must not stay: /usr/local/sbin/seawall-helper reverse <plan id>",
            "# WARNING: a plan with a timer still waits for its confirm. The next command stops its automatic undo, so its step then stays",
            "systemctl stop 'seawall-reverse-*.timer' 'seawall-undo-ssh@*.timer' 'seawall-undo-firewall@*.timer'",
            "while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-reverse-*.service' 'seawall-undo-ssh@*.service' 'seawall-undo-firewall@*.service' | grep -q .; do sleep 1; done",
            "for name in guard-ssh guard-firewall; do systemctl disable --now seawall-$name.socket; done",
            "systemctl stop 'seawall-check@*.service' 'seawall-files@*.service' 'seawall-check-root@*.service' 'seawall-read-ssh@*.service' 'seawall-read-firewall@*.service' 'seawall-guard-ssh@*.service' 'seawall-guard-firewall@*.service'",
            "systemctl disable seawall-firewall.service",
            "userdel seawall-read",
            "userdel seawall-write",
            "userdel seawall-check",
            "userdel seawall-files",
            "userdel seawall-read-ssh",
            "userdel seawall-read-firewall",
            "userdel seawall-fix-firewall",
            "rm -f /usr/local/sbin/seawall-helper /etc/sudoers.d/seawall /etc/systemd/system/seawall-check.socket /etc/systemd/system/seawall-check@.service /etc/systemd/system/seawall-files.socket /etc/systemd/system/seawall-files@.service /etc/systemd/system/seawall-check-root.socket /etc/systemd/system/seawall-check-root@.service /etc/systemd/system/seawall-read-ssh.socket /etc/systemd/system/seawall-read-ssh@.service /etc/systemd/system/seawall-read-firewall.socket /etc/systemd/system/seawall-read-firewall@.service /etc/systemd/system/seawall-fix-ssh.socket /etc/systemd/system/seawall-fix-ssh@.service /etc/systemd/system/seawall-fix-account.socket /etc/systemd/system/seawall-fix-account@.service /etc/systemd/system/seawall-fix-firewall.socket /etc/systemd/system/seawall-fix-firewall@.service /etc/systemd/system/seawall-guard-ssh.socket /etc/systemd/system/seawall-guard-ssh@.service /etc/systemd/system/seawall-undo-ssh@.service /etc/systemd/system/seawall-guard-firewall.socket /etc/systemd/system/seawall-guard-firewall@.service /etc/systemd/system/seawall-undo-firewall@.service /etc/systemd/system/seawall-firewall.service /etc/systemd/system/nftables.service.d/00-seawall.conf /etc/systemd/system/nftables.service.d/seawall.conf /etc/systemd/system/nftables.service.d/seawall-path.conf /etc/seawall-target/.lock",
            "systemctl daemon-reload",
            "rm -rf /run/seawall-target /etc/seawall-target/login /var/lib/seawall-read /var/lib/seawall-write",
            "rm -rf /etc/seawall-target/nftables /etc/seawall-target/root",
            "rm -rf /var/lib/seawall-target",
            "rm -rf /var/lib/seawall-pending",
        ]
        .iter()
        .map(|c| format!("on each target: {c}")),
    );
    lines
}

#[test]
fn uninstall_removes_each_item_and_a_second_run_removes_nothing() {
    let t = Installed::new();
    let fp = t.record();
    let out = t.run(&[], &[("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let mut expected: Vec<String> = UNITS
        .iter()
        .chain(&["etc/seawall", "var/lib/seawall/keys"])
        .chain(&ADVISORIES)
        .chain(&["etc/sysusers.d/seawall.conf"])
        .map(|p| format!("removed <root>/{p}"))
        .collect();
    expected.extend(
        [
            "removed user seawall-retest",
            "removed user seawall-exec",
            "removed user seawall-gw",
            "removed user seawall-lookup",
            "removed user seawall-feed",
            "removed group seawall-operators",
            "removed group seawall-approvers",
        ]
        .map(String::from),
    );
    expected.extend(PROGRAMS.iter().map(|p| format!("removed <root>/{p}")));
    expected.extend(uninstall_tail(
        true,
        &[r#"placed web-1 p2 {"saved_state":"p2"}"#],
        &["web-1", "db-1"],
    ));
    expected.push(format!("fingerprint: {fp}"));
    assert_eq!(t.lines(&out), expected);
    assert_eq!(
        t.commands(),
        [
            "systemctl disable --now seawall-fetch.timer",
            "systemctl stop seawall-fetch.service",
            "systemctl reset-failed seawall-fetch.service",
            "systemctl disable --now seawall-retest.timer",
            "systemctl disable --now seawall-gatewayd.service",
            "systemctl disable --now seawall-lookupd.service",
            "systemctl disable --now seawall-executord.service",
            "systemctl stop seawall-retest.service",
            "systemctl daemon-reload",
            "chown -R 0:0 <root>/var/lib/seawall/record",
            "userdel --root <root> seawall-retest",
            "userdel --root <root> seawall-exec",
            "userdel --root <root> seawall-gw",
            "userdel --root <root> seawall-lookup",
            "userdel --root <root> seawall-feed",
            "groupdel --root <root> seawall-operators",
            "groupdel --root <root> seawall-approvers",
        ]
    );
    for item in UNITS.iter().chain(&PROGRAMS).chain(&ADVISORIES).chain(&[
        "etc/seawall",
        "var/lib/seawall/keys",
        "etc/sysusers.d/seawall.conf",
    ]) {
        assert!(fs::symlink_metadata(t.path(item)).is_err(), "{item}");
    }
    // The record stays, and so do the other users and groups.
    assert_eq!(
        evidence::verify_chain(t.path("var/lib/seawall/record")).unwrap(),
        fp
    );
    assert_eq!(
        fs::read_to_string(t.path("etc/passwd")).unwrap(),
        "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"
    );
    assert_eq!(
        fs::read_to_string(t.path("etc/group")).unwrap(),
        "root:x:0:\nalice:x:1000:\n"
    );

    // The second run removes nothing and runs no command.
    let out = t.run(&[], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let mut expected = vec!["nothing to remove".to_string()];
    expected.extend(uninstall_tail(
        false,
        &[r#"placed web-1 p2 {"saved_state":"p2"}"#],
        &[],
    ));
    expected.push(format!("fingerprint: {fp}"));
    assert_eq!(t.lines(&out), expected);
    assert!(t.commands().is_empty());

    let out = t.run(&["--json"], &[]);
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["error"], Value::Null);
    assert_eq!(json["removed"], json!([]));
    assert_eq!(
        json["kept"],
        json!({"path": t.path("var/lib/seawall/record").display().to_string(), "owner_root": false})
    );
    assert_eq!(json["placed"].as_array().unwrap().len(), 1);
    assert_eq!(json["placed"][0]["corr"], "p2");
    assert_eq!(json["placed"][0]["kind"], "placed");
    assert_eq!(json["targets"], json!([]));
    assert_eq!(
        json["target_commands"][0],
        "for name in fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall; do systemctl disable --now seawall-$name.socket; done"
    );
    assert_eq!(json["target_commands"].as_array().unwrap().len(), 24);
    assert_eq!(json["fingerprint"], fp);
}

/// The lines and the commands of an uninstall that finds a content folder are those of one that
/// does not, with the lines and the command of the folder added.
#[test]
fn uninstall_keeps_the_content_folder_and_gives_it_to_root() {
    let digest = "a".repeat(64);
    let file = format!("var/lib/seawall/content/{digest}");
    let install = |content: bool| {
        let t = Installed::new();
        t.record();
        if content {
            t.write(&file, "a draft\n");
        }
        t
    };
    let env = [("USERGROUPS", "yes")];
    let (without, with) = (install(false), install(true));
    let mut lines = without.lines(&without.run(&[], &env));
    let mut commands = without.commands();
    let out = with.run(&[], &env);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let after = |items: &[String], start: &str| {
        items.iter().position(|i| i.starts_with(start)).unwrap() + 1
    };
    let hint = "the content folder stays because the record names its files: copy it with the \
                record, then remove it by hand with rm -rf <root>/var/lib/seawall/content";
    let at = after(&lines, "the record stays");
    lines.insert(at, "kept <root>/var/lib/seawall/content owner root".into());
    lines.insert(at + 1, hint.into());
    assert_eq!(with.lines(&out), lines);
    // Both folders are root's before the first user goes.
    let at = after(&commands, "chown");
    assert!(commands[at].starts_with("userdel"), "{commands:?}");
    commands.insert(at, "chown -R 0:0 <root>/var/lib/seawall/content".into());
    assert_eq!(with.commands(), commands);
    assert_eq!(fs::read_to_string(with.path(&file)).unwrap(), "a draft\n");

    // The second run changes nothing and still names the folder.
    let out = with.run(&[], &[]);
    let lines = with.lines(&out);
    assert_eq!(lines[0], "nothing to remove");
    assert_eq!(lines[3], "kept <root>/var/lib/seawall/content");
    let json = json_of(&with.run(&["--json"], &[]));
    let path = with.path("var/lib/seawall/content").display().to_string();
    assert_eq!(
        json["kept_content"],
        json!({ "path": path, "owner_root": false })
    );
    assert!(with.commands().is_empty());
}

#[test]
fn uninstall_stops_before_the_users_when_a_folder_cannot_be_given_to_root() {
    let t = Installed::new();
    t.record();
    t.write("var/lib/seawall/content/x", "x\n");
    let out = t.run(&["--json"], &[("STUB_FAIL", "chown")]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out)["error"], "uninstall_failed");
    assert!(!t.commands().iter().any(|c| c.starts_with("userdel")));
    assert_eq!(fs::read_to_string(t.path("etc/passwd")).unwrap(), PASSWD);
    // The next run gives both folders again.
    let out = t.run(&["--json"], &[("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json = json_of(&out);
    assert_eq!(json["kept"]["owner_root"], true);
    assert_eq!(json["kept_content"]["owner_root"], true);
    assert_eq!(
        t.commands()[..3],
        [
            "chown -R 0:0 <root>/var/lib/seawall/record",
            "chown -R 0:0 <root>/var/lib/seawall/content",
            "userdel --root <root> seawall-retest",
        ]
    );
}

#[test]
fn uninstall_json_lists_the_removed_items() {
    let t = Installed::new();
    t.record();
    let out = t.run(&["--json"], &[("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json = json_of(&out);
    assert_eq!(json["kept_content"], Value::Null);
    let removed = json["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 24);
    assert_eq!(removed[0], t.path(UNITS[0]).display().to_string());
    assert_eq!(removed[12], "user seawall-retest");
    assert_eq!(removed[23], t.path(PROGRAMS[4]).display().to_string());
    assert_eq!(json["kept"]["owner_root"], true);
    assert_eq!(json["targets"], json!(["web-1", "db-1"]));
    assert_eq!(json["scope_error"], Value::Null);
    assert_eq!(json["record_error"], Value::Null);
}

#[test]
fn uninstall_removes_a_group_that_userdel_left() {
    let t = Installed::new();
    let out = t.run(&[], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let lines = t.lines(&out);
    let groups: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("removed group"))
        .collect();
    assert_eq!(
        groups,
        [
            "removed group seawall-retest",
            "removed group seawall-exec",
            "removed group seawall-gw",
            "removed group seawall-lookup",
            "removed group seawall-feed",
            "removed group seawall-operators",
            "removed group seawall-approvers",
        ]
    );
    let commands = t.commands();
    for group in ["seawall-gw", "seawall-lookup"] {
        let command = format!("groupdel --root <root> {group}");
        assert!(commands.contains(&command), "{commands:?}");
    }
    assert_eq!(
        fs::read_to_string(t.path("etc/group")).unwrap(),
        "root:x:0:\nalice:x:1000:\n"
    );
}

#[test]
fn uninstall_stops_at_a_failed_command_and_a_second_run_goes_on() {
    let t = Installed::new();
    let fp = t.record();
    let out = t.run(&[], &[("STUB_FAIL", "userdel"), ("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(1));
    let mut expected: Vec<String> = UNITS
        .iter()
        .chain(&["etc/seawall", "var/lib/seawall/keys"])
        .chain(&ADVISORIES)
        .chain(&["etc/sysusers.d/seawall.conf"])
        .map(|p| format!("removed <root>/{p}"))
        .collect();
    // The scope file is gone now, so the failed run names the targets and their commands.
    let mut tail = uninstall_tail(
        false,
        &[r#"placed web-1 p2 {"saved_state":"p2"}"#],
        &["web-1", "db-1"],
    );
    tail.drain(..2);
    expected.extend(tail);
    expected.push(format!("fingerprint: {fp}"));
    assert_eq!(t.lines(&out), expected);
    assert!(fs::symlink_metadata(t.path("etc/seawall/scope.toml")).is_err());
    let err = stderr(&out);
    assert!(
        err.starts_with("seawall: uninstall_failed: userdel --root "),
        "{err}"
    );
    assert!(err.contains("seawall-retest"), "{err}");
    assert!(err.contains("userdel: stub failure"), "{err}");
    let logged = t.commands();
    assert_eq!(
        logged.last().unwrap(),
        "userdel --root <root> seawall-retest"
    );

    let out = t.run(&["--json"], &[("STUB_FAIL", "userdel")]);
    let json = json_of(&out);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"], "uninstall_failed");
    assert!(json["detail"].as_str().unwrap().contains("userdel"));
    assert_eq!(json["removed"], json!([]));
    assert_eq!(json["placed"][0]["corr"], "p2");
    assert_eq!(json["targets"], json!([]));
    assert_eq!(json["target_commands"].as_array().unwrap().len(), 24);
    assert_eq!(json["kept"], Value::Null);
    assert_eq!(json["fingerprint"], fp);
    t.commands();

    // The next run goes on from there.
    let out = t.run(&[], &[("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let lines = t.lines(&out);
    assert_eq!(lines[0], "removed user seawall-retest");
    assert_eq!(lines[11], "removed <root>/usr/local/bin/seawall");
    assert_eq!(lines[12], "kept <root>/var/lib/seawall/record owner root");
    assert_eq!(
        t.commands(),
        [
            "chown -R 0:0 <root>/var/lib/seawall/record",
            "userdel --root <root> seawall-retest",
            "userdel --root <root> seawall-exec",
            "userdel --root <root> seawall-gw",
            "userdel --root <root> seawall-lookup",
            "userdel --root <root> seawall-feed",
            "groupdel --root <root> seawall-operators",
            "groupdel --root <root> seawall-approvers",
        ]
    );
}

/// An installation from before the lookup service and the download of the security data has none of
/// their items.
#[test]
fn uninstall_without_the_lookup_service_and_the_download() {
    let t = Installed::new();
    for file in [
        "etc/systemd/system/seawall-lookupd.service",
        "etc/systemd/system/seawall-fetch.timer",
        "etc/systemd/system/seawall-fetch.service",
        "usr/local/bin/seawall-lookupd",
        "usr/local/bin/seawall-fetch",
    ] {
        fs::remove_file(t.path(file)).unwrap();
    }
    for folder in ADVISORIES {
        fs::remove_dir_all(t.path(folder)).unwrap();
    }
    for (file, text) in [("etc/passwd", PASSWD), ("etc/group", GROUP)] {
        let lines = text
            .lines()
            .filter(|l| !l.contains("lookup") && !l.contains("feed"));
        t.write(file, &lines.map(|l| format!("{l}\n")).collect::<String>());
    }
    let out = t.run(&[], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let lines = t.lines(&out);
    assert!(lines.contains(&"removed user seawall-gw".to_string()));
    let commands = t.commands();
    assert!(!commands.is_empty());
    for line in lines.iter().chain(&commands) {
        for item in ["lookup", "fetch", "feed", "advisories"] {
            assert!(!line.contains(item), "{line}");
        }
    }
}

#[test]
fn uninstall_with_no_scope_file_and_no_record() {
    let t = Installed::new();
    fs::remove_file(t.path("etc/seawall/scope.toml")).unwrap();
    let out = t.run(&[], &[("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let lines = t.lines(&out);
    // No record folder: nothing to give to root.
    assert!(
        lines.contains(&"kept <root>/var/lib/seawall/record".to_string()),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("target:") || l.starts_with("placed"))
    );
    assert_eq!(lines.last().unwrap(), "fingerprint: unknown");
    assert!(!t.commands().iter().any(|c| c.starts_with("chown")));
}

#[test]
fn uninstall_names_a_record_and_a_scope_file_that_cannot_be_read() {
    let t = Installed::new();
    t.record();
    break_record(&t.path("var/lib/seawall/record"));
    t.write("etc/seawall/scope.toml", "not toml [[");
    let out = t.run(&[], &[("USERGROUPS", "yes")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let lines = t.lines(&out);
    assert!(
        lines.iter().any(|l| l.starts_with("record unreadable: ")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("scope file unreadable: ")),
        "{lines:?}"
    );
    assert!(lines.contains(&"removed <root>/usr/local/bin/seawall".to_string()));
    assert_eq!(lines.last().unwrap(), "fingerprint: unknown");
    let json = json_of(&t.run(&["--json"], &[]));
    assert!(json["record_error"].is_string());
    assert_eq!(json["open_plans"], json!([]));
    assert_eq!(json["fingerprint"], Value::Null);
}

const PROBE_KEY: [&str; 2] = [
    "var/lib/seawall/keys/gw/probe",
    "var/lib/seawall/keys/probe.pub",
];

/// Each plan that the record leaves open gets a warning, in a failed run and in a whole one. The
/// printed commands remove the undo of its step.
#[test]
fn uninstall_warns_about_each_open_plan() {
    let t = Installed::new();
    let applied = json!({"apply": {"ok": true}});
    // The plan, its lines after the first `intent`, and whether it is open.
    type Line = (Kind, &'static str, Option<State>);
    let plans: [(&str, &[Line], bool); 7] = [
        ("p-applying", &[], true),
        (
            "p-due",
            &[(Kind::Outcome, "apply", Some(State::Failed))],
            true,
        ),
        (
            "p-reversing",
            &[
                (Kind::Outcome, "apply", Some(State::Applied)),
                (Kind::Intent, "reverse", None),
            ],
            true,
        ),
        (
            "p-stuck",
            &[
                (Kind::Outcome, "apply", Some(State::Applied)),
                (Kind::Intent, "reverse", None),
                (Kind::Outcome, "reverse", Some(State::Failed)),
            ],
            true,
        ),
        (
            "p-unknown",
            &[(Kind::Outcome, "apply", Some(State::Unknown))],
            true,
        ),
        (
            "p-applied",
            &[(Kind::Outcome, "apply", Some(State::Applied))],
            false,
        ),
        (
            "p-reversed",
            &[
                (Kind::Outcome, "apply", Some(State::Applied)),
                (Kind::Intent, "reverse", None),
                (Kind::Outcome, "reverse", Some(State::Reversed)),
            ],
            false,
        ),
    ];
    let mut writer = Writer::open(t.path("var/lib/seawall/record"), 1 << 20).unwrap();
    for (plan, lines, _) in plans {
        let first: &[Line] = &[(Kind::Intent, "apply", None)];
        for &(kind, action, state) in first.iter().chain(lines) {
            let mut line = event(1);
            line.kind = kind;
            line.corr = Some(plan.into());
            line.action = Some(action.into());
            line.state = state;
            line.outputs = match kind {
                Kind::Intent => json!({"plan_id": plan, "check": "ssh-password-login"}),
                _ => applied.clone(),
            };
            writer.append(&line).unwrap();
        }
    }
    drop(writer);
    let open: Vec<&str> = plans.iter().filter(|p| p.2).map(|p| p.0).collect();
    let warnings: Vec<String> = open
        .iter()
        .map(|plan| {
            format!(
                "warning: plan {plan} on web-1 is not settled. Its step can still be in force, and \
                 the commands below remove its undo"
            )
        })
        .collect();
    let expected: Vec<Value> = open
        .iter()
        .map(|plan| json!({"plan_id": plan, "target": "web-1"}))
        .collect();
    for (env, code) in [(&[("STUB_FAIL", "userdel")][..], 1), (&[][..], 0)] {
        let out = t.run(&[], env);
        assert_eq!(out.status.code(), Some(code), "{}", stderr(&out));
        let lines = t.lines(&out);
        // The warnings stand directly before the commands that they name.
        let commands = lines
            .iter()
            .position(|l| l.starts_with("on each target: "))
            .unwrap();
        assert_eq!(lines[commands - warnings.len()..commands], warnings);
        let count = lines.iter().filter(|l| l.starts_with("warning: ")).count();
        assert_eq!(count, warnings.len(), "{lines:?}");
        let json = json_of(&t.run(&["--json"], env));
        assert_eq!(json["open_plans"], json!(expected));
    }
}

/// The gateway works until the uninstall stops it, so a plan can start after the first read of the
/// record. It gets its warning, also when the gateway was cut off in the middle of a line. When the
/// second read gives nothing, the plans of the first one keep theirs.
#[test]
fn uninstall_warns_about_a_plan_that_starts_before_the_gateway_stops() {
    let unread = "warning: the record cannot be read to its end, so it can hide an open plan. Look \
                  for open plans on each target";
    // The later record from its two forms, the open plans, and whether the record is unreadable.
    type Later = fn(&str) -> String;
    let rows: [(Later, &[&str], bool); 3] = [
        (|whole| whole.into(), &["p-old", "p-late"], false),
        (
            |whole| format!("{whole}{{\"v\":"),
            &["p-old", "p-late"],
            true,
        ),
        (|_| "not a record\n".into(), &["p-old"], true),
    ];
    for (later, open, is_unread) in rows {
        let t = Installed::new();
        let folder = t.path("var/lib/seawall/record");
        let file = folder.join("evidence-000001.jsonl");
        let mut writer = Writer::open(&folder, 1 << 20).unwrap();
        let mut texts = Vec::new();
        for plan in ["p-old", "p-late"] {
            let mut line = event(1);
            line.kind = Kind::Intent;
            line.corr = Some(plan.into());
            line.action = Some("apply".into());
            line.state = None;
            line.outputs = json!({"plan_id": plan, "check": "ssh-password-login"});
            writer.append(&line).unwrap();
            texts.push(fs::read_to_string(&file).unwrap());
        }
        drop(writer);
        fs::write(&file, &texts[0]).unwrap();
        t.write("later", &later(&texts[1]));
        let (copy, record) = (t.path("later"), file.display().to_string());
        let env = [
            ("STUB_LATER", copy.to_str().unwrap()),
            ("STUB_RECORD", record.as_str()),
        ];
        let out = t.run(&[], &env);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let mut warnings: Vec<String> = open
            .iter()
            .map(|plan| {
                format!(
                    "warning: plan {plan} on web-1 is not settled. Its step can still be in force, \
                     and the commands below remove its undo"
                )
            })
            .collect();
        warnings.extend(is_unread.then(|| unread.to_string()));
        let lines = t.lines(&out);
        let shown: Vec<&String> = lines
            .iter()
            .filter(|l| l.starts_with("warning: "))
            .collect();
        assert_eq!(shown, warnings.iter().collect::<Vec<_>>());
        let named = lines.iter().any(|l| l.starts_with("record unreadable: "));
        assert_eq!(named, is_unread, "{lines:?}");
    }
}

/// The items with `/keys` in the name of an output of `uninstall`.
fn removed_keys(items: impl IntoIterator<Item = String>) -> Vec<String> {
    items
        .into_iter()
        .filter(|l| l.contains("/var/lib/seawall/keys"))
        .collect()
}

#[test]
fn uninstall_names_the_files_of_the_probe_key() {
    let keys = "removed <root>/var/lib/seawall/keys";
    let [private, public] = PROBE_KEY.map(|p| format!("removed <root>/{p}"));
    for (files, expected) in [
        (&PROBE_KEY[..], vec![private.as_str(), &public, keys]),
        (&PROBE_KEY[..1], vec![&private, keys]),
        (&PROBE_KEY[1..], vec![&public, keys]),
    ] {
        let t = Installed::new();
        for file in files {
            t.write(file, "x\n");
        }
        let out = t.run(&[], &[]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let lines = t.lines(&out);
        let at = lines.iter().position(|l| *l == expected[0]).unwrap();
        assert_eq!(lines[at..at + expected.len()], expected);
        assert_eq!(removed_keys(lines), expected);
        assert!(missing(&t.path("var/lib/seawall/keys")));
    }

    let t = Installed::new();
    for file in PROBE_KEY {
        t.write(file, "x\n");
    }
    let json = json_of(&t.run(&["--json"], &[]));
    let removed = json["removed"].as_array().unwrap().iter();
    let expected = [PROBE_KEY[0], PROBE_KEY[1], "var/lib/seawall/keys"];
    assert_eq!(
        removed_keys(removed.map(|v| v.as_str().unwrap().to_string())),
        expected.map(|p| t.path(p).display().to_string())
    );
}

/// The gateway user can put a folder at the name of the private key. It goes with the key folder.
#[test]
fn uninstall_removes_a_folder_at_the_name_of_the_probe_key() {
    let t = Installed::new();
    t.write("var/lib/seawall/keys/gw/probe/file", "x\n");
    let out = t.run(&[], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        removed_keys(t.lines(&out)),
        ["removed <root>/var/lib/seawall/keys"]
    );
    assert!(missing(&t.path("var/lib/seawall/keys")));
}

#[test]
fn uninstall_goes_on_after_a_file_of_the_probe_key_could_not_be_removed() {
    if id_of("-u") == "0" {
        // Root removes a file from a read-only folder, so the failure cannot be made this way.
        return;
    }
    let t = Installed::new();
    for file in PROBE_KEY {
        t.write(file, "x\n");
    }
    let keys = t.path("var/lib/seawall/keys");
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o500)).unwrap();
    let out = t.run(&[], &[]);
    assert_eq!(out.status.code(), Some(1));
    let start = format!(
        "seawall: uninstall_failed: {}: ",
        t.path(PROBE_KEY[1]).display()
    );
    assert!(stderr(&out).starts_with(&start), "{}", stderr(&out));
    let [private, public] = PROBE_KEY.map(|p| format!("removed <root>/{p}"));
    assert_eq!(removed_keys(t.lines(&out)), [private]);
    assert!(missing(&t.path(PROBE_KEY[0])));

    fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
    let out = t.run(&[], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        removed_keys(t.lines(&out)),
        [public, "removed <root>/var/lib/seawall/keys".to_string()]
    );
}

/// A running `seawall web`, killed on drop.
struct WebPage(Child);

impl WebPage {
    fn start(args: &[&str]) -> WebPage {
        let child = Command::new(BIN)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        WebPage(child)
    }

    /// Reads one line of a stream of the program.
    fn line(from: &mut impl BufRead) -> String {
        let mut line = String::new();
        from.read_line(&mut line).unwrap();
        line.trim_end().to_string()
    }
}

impl Drop for WebPage {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The host and the code of an address of the page.
fn host_and_code(address: &str) -> (&str, &str) {
    let address = address.strip_prefix("http://").unwrap();
    address.split_once("/#code=").unwrap()
}

/// Sends one request as the page does, and gives the status and the body.
fn ask_page(host: &str, line: &str, key: &str, body: &str) -> (String, String) {
    let mut stream = std::net::TcpStream::connect(host).unwrap();
    write!(
        stream,
        "{line} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
         Authorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let answer = std::io::read_to_string(stream).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap();
    (status.to_string(), body.to_string())
}

fn sign_in(address: &str) -> (String, String) {
    let (host, code) = host_and_code(address);
    let body = json!({"code": code}).to_string();
    ask_page(host, "POST /api/session", "", &body)
}

/// Whether the page is built in depends on `web/dist/` at the build, so this checks the case that
/// holds.
#[test]
fn web_serves_the_page_or_says_how_to_build_it() {
    if web::Page::built().is_none() {
        let out = run(&["web"]);
        assert_eq!(out.status.code(), Some(1));
        let error = stderr(&out);
        assert!(error.starts_with("seawall: page_missing: "), "{error}");
        let reason = "`cargo run --locked -p xtask -- web-build`";
        assert!(error.contains(reason), "{error}");
        assert_eq!(stdout(&out), "fingerprint: unknown\n");
        let out = run(&["web", "--json"]);
        assert_eq!(out.status.code(), Some(1));
        let json = json_of(&out);
        assert_eq!(json["error"], "page_missing");
        assert!(json["detail"].as_str().unwrap().contains(reason));
        assert_eq!(json["fingerprint"], Value::Null);
        return;
    }

    let mut page = WebPage::start(&["web"]);
    let mut lines = BufReader::new(page.0.stdout.take().unwrap());
    let next_address = |lines: &mut BufReader<_>| {
        let address = WebPage::line(lines);
        assert!(WebPage::line(lines).starts_with("Copy this address, do not click it."));
        assert!(WebPage::line(lines).starts_with("Enter gives a new address"));
        address
    };
    let first = next_address(&mut lines);
    let (host, _) = host_and_code(&first);
    let (status, body) = sign_in(&first);
    assert_eq!(status, "200");
    let key = serde_json::from_str::<Value>(&body).unwrap()["key"].clone();
    let key = key.as_str().unwrap();
    let (status, state) = ask_page(host, "GET /api/state", key, "");
    assert_eq!(status, "200");
    let state: Value = serde_json::from_str(&state).unwrap();
    assert_eq!(state["user"], id_of("-un"));

    // Enter ends the session. The end of the input ends nothing, and the program says that Enter does
    // nothing from then on.
    let mut input = page.0.stdin.take().unwrap();
    input.write_all(b"\n").unwrap();
    let second = next_address(&mut lines);
    assert_ne!(first, second);
    assert_eq!(ask_page(host, "GET /api/state", key, "").0, "403");
    assert_eq!(sign_in(&second).0, "200");
    assert_eq!(sign_in(&second).0, "403");
    let told = WebPage::line(&mut lines);
    assert!(told.starts_with("This address was used twice."), "{told}");
    assert!(told.ends_with("Press Enter for a new address."), "{told}");
    input.write_all(b"\n").unwrap();
    let third = next_address(&mut lines);
    drop(input);
    let told = WebPage::line(&mut lines);
    assert!(told.starts_with("The input has ended"), "{told}");
    assert_eq!(sign_in(&third).0, "200");
    assert_eq!(sign_in(&third).0, "403");
    let told = WebPage::line(&mut lines);
    assert!(told.ends_with("Start seawall web again."), "{told}");

    let mut page = WebPage::start(&["web", "--json"]);
    let mut lines = BufReader::new(page.0.stdout.take().unwrap());
    let json: Value = serde_json::from_str(&WebPage::line(&mut lines)).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["fingerprint"], Value::Null);
    let address = json["address"].as_str().unwrap();
    assert_eq!(sign_in(address).0, "200");
    assert_eq!(sign_in(address).0, "403");
    let mut errors = BufReader::new(page.0.stderr.take().unwrap());
    let told = WebPage::line(&mut errors);
    assert!(told.ends_with("Start seawall web again."), "{told}");
}

// ---- model statement ----

const MODEL_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WEAK_CLAIM: &str = "Its unit's address settings were not read or allow more.";

/// The settings file of the stored statements, so its digest is theirs.
fn local_settings() -> String {
    format!(
        "mode = 'local'\n\n[local]\nurl = 'http://127.0.0.1:8080/v1'\nmodel = 'gpt-oss-120b'\n\
         model_sha256 = '{MODEL_DIGEST}'\n"
    )
}

/// What the planned unit gives while it runs, with this allow list.
fn planned_unit(allow: &str) -> String {
    format!(
        "IPAddressAllow={allow}\nIPAddressDeny=::/0 0.0.0.0/0\nUser=seawall-model\n\
         LoadState=loaded\nActiveState=active\n"
    )
}

/// A folder with a settings file and a stub `systemctl`, which logs its arguments.
struct Model {
    dir: TempDir,
    path: String,
}

impl Model {
    /// The stub prints `shown` and then runs the shell line `end`.
    fn new(shown: &str, end: &str) -> Model {
        let dir = TempDir::new();
        let stubs = dir.path("stubs");
        fs::create_dir_all(&stubs).unwrap();
        script::write_script(
            &stubs.join("systemctl"),
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> '{}'; done\ncat <<'END'\n{shown}END\n{end}\n",
                dir.path("log").display()
            ),
        );
        let path = format!(
            "{}:{}",
            stubs.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Model { dir, path }
    }

    fn settings(self, text: &str) -> Model {
        fs::write(self.dir.path("model.toml"), text).unwrap();
        self
    }

    fn run(&self, extra: &[&str]) -> Output {
        self.run_with(&self.dir.path("model.toml"), extra)
    }

    fn run_with(&self, config: &Path, extra: &[&str]) -> Output {
        Command::new(BIN)
            .args(["model", "statement", "--config"])
            .arg(config)
            .args(extra)
            .env("PATH", &self.path)
            .output()
            .unwrap()
    }

    /// The arguments that the stub got since the last call.
    fn asked(&self) -> Vec<String> {
        let log = self.dir.path("log");
        let text = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_file(&log);
        text.lines().map(String::from).collect()
    }

    /// Runs the command as text and with `--json`, both with exit 0, and checks that JSON says
    /// what the text says.
    fn statement(&self) -> (String, Value) {
        let out = self.run(&[]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(stderr(&out), "");
        let text = stdout(&out);
        let out = self.run(&["--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let json = json_of(&out);
        assert_eq!(json["ok"], true);
        for key in ["error", "detail", "fingerprint", "hosted"] {
            assert_eq!(json[key], Value::Null, "{key}");
        }
        let after = |label: &str| -> Vec<String> {
            text.lines()
                .filter_map(|line| line.strip_prefix(label))
                .map(String::from)
                .collect()
        };
        let joined = |key: &str| {
            let items = json[key].as_array().unwrap().iter();
            let items: Vec<&str> = items.map(|item| item.as_str().unwrap()).collect();
            items.join(", ")
        };
        assert_eq!(json["connections"], json!(after("connection: ")));
        assert_eq!(json["claims"], json!(after("claim: ")));
        assert_eq!([joined("prompt_holds")], *after("a prompt holds: "));
        assert_eq!(
            [joined("prompt_never_takes")],
            *after("Seawall itself never puts into a prompt: ")
        );
        assert_eq!(
            json!([json["prompt_limit"]]),
            json!(after("limit of the filter: "))
        );
        let path = self.dir.path("model.toml");
        let found = if path.exists() { "found" } else { "not found" };
        assert_eq!(after("settings file: "), [format!("{found} at {path:?}")]);
        assert_eq!(json["config_path"], path.to_str().unwrap());
        assert_eq!(json["config_found"], path.exists());
        assert_eq!(after("mode: "), [json["mode"].as_str().unwrap()]);
        assert_eq!(
            after("default route: "),
            [json["default_route"].as_str().unwrap_or("none")]
        );
        assert_eq!(
            after("config_sha256: "),
            [json["config_sha256"].as_str().unwrap_or("none")]
        );
        (text, json)
    }
}

/// The stored text of a statement for the settings file of `model`, with the last line that every
/// command prints.
fn stored_statement(name: &str, model: &Model) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../model/tests/fixtures/statement")
        .join(format!("{name}.txt"));
    let text = fs::read_to_string(path).unwrap();
    let default = "\"/etc/seawall/model.toml\"";
    assert_eq!(text.matches(default).count(), 1, "{name}");
    let used = format!("{:?}", model.dir.path("model.toml"));
    text.replace(default, &used) + "fingerprint: unknown\n"
}

#[test]
fn model_statement_without_a_file_says_off() {
    let not_found =
        "IPAddressAllow=\nIPAddressDeny=\nUser=\nLoadState=not-found\nActiveState=inactive\n";
    let t = Model::new(not_found, "");
    let (text, json) = t.statement();
    assert_eq!(text, stored_statement("off", &t));
    assert_eq!(json["local"], Value::Null);
    assert_eq!(
        json["service"],
        json!({"unit": "seawall-modeld.service", "load_state": "not-found",
            "active_state": "inactive", "user": null, "ip_address_deny": [],
            "ip_address_allow": []})
    );
}

#[test]
fn model_statement_names_a_mistyped_settings_file() {
    let t = Model::new(&planned_unit("127.0.0.0/8 ::1/128"), "").settings(&local_settings());
    for name in ["modle.toml", "missing/model.toml", "a\nclaim: b\u{1b}[2K"] {
        let path = t.dir.path(name);
        let out = t.run_with(&path, &[]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(
            text.starts_with(&format!(
                "settings file: not found at {path:?}\nmode: off\n"
            )),
            "{text}"
        );
        assert_eq!(text.matches("\nclaim: ").count(), 2, "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        let out = t.run_with(&path, &["--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let json = json_of(&out);
        assert_eq!(json["config_found"], false);
        assert_eq!(json["config_path"], path.to_str().unwrap());
        assert_eq!(json["mode"], "off");
    }
}

#[test]
fn model_statement_in_mode_local_follows_the_unit() {
    let t = Model::new(&planned_unit("::1/128 127.0.0.0/8"), "").settings(&local_settings());
    let (text, json) = t.statement();
    assert_eq!(text, stored_statement("local_unit_ok", &t));
    assert_eq!(
        json["local"],
        json!({"url": "http://127.0.0.1:8080/v1", "model": "gpt-oss-120b",
            "model_sha256": MODEL_DIGEST, "model_path": null, "api_key_file": null,
            "timeout_seconds": 600, "max_output_tokens": 4096})
    );
    assert_eq!(
        json["service"],
        json!({"unit": "seawall-modeld.service", "load_state": "loaded",
            "active_state": "active", "user": "seawall-model",
            "ip_address_deny": ["0.0.0.0/0", "::/0"],
            "ip_address_allow": ["127.0.0.0/8", "::1/128"]})
    );
}

#[test]
fn model_statement_opens_neither_file_that_the_settings_name() {
    let settings = local_settings()
        + "model_path = '/nonexistent/model.gguf'\napi_key_file = '/nonexistent/key'\n";
    let t = Model::new(&planned_unit("127.0.0.0/8 ::1/128"), "").settings(&settings);
    let (text, json) = t.statement();
    assert!(
        text.contains("model file check: the model service checks /nonexistent/model.gguf\n"),
        "{text}"
    );
    assert!(text.contains("runtime key: sent to the runtime, from /nonexistent/key\n"));
    assert_eq!(json["local"]["model_path"], "/nonexistent/model.gguf");
    assert_eq!(json["local"]["api_key_file"], "/nonexistent/key");
}

#[test]
fn model_statement_makes_the_weaker_claim_when_the_unit_is_not_read() {
    let whole = planned_unit("127.0.0.0/8 ::1/128");
    let mut no_program = Model::new("", "").settings(&local_settings());
    no_program.path = no_program.dir.path("empty").display().to_string();
    for (case, t) in [
        ("no systemctl", no_program),
        (
            "exit 1",
            Model::new(&whole, "exit 1").settings(&local_settings()),
        ),
        (
            "killed",
            Model::new(&whole, "kill -9 $$").settings(&local_settings()),
        ),
    ] {
        let (text, json) = t.statement();
        assert_eq!(text, stored_statement("local_unit_unread", &t), "{case}");
        assert_eq!(json["service"], Value::Null, "{case}");
        assert!(json["claims"][0].as_str().unwrap().ends_with(WEAK_CLAIM));
    }
}

#[test]
fn model_statement_asks_systemd_for_five_properties() {
    let t = Model::new(&planned_unit("127.0.0.0/8 ::1/128"), "");
    t.run(&[]);
    assert_eq!(
        t.asked(),
        [
            "show",
            "seawall-modeld.service",
            "--no-pager",
            "--property=LoadState,ActiveState,User,IPAddressDeny,IPAddressAllow"
        ]
    );
}

#[test]
fn model_statement_refuses_an_invalid_file() {
    let settings = local_settings().replace("127.0.0.1", "192.0.2.1");
    let t = Model::new(&planned_unit("127.0.0.0/8 ::1/128"), "").settings(&settings);
    let out = t.run(&[]);
    assert_eq!(out.status.code(), Some(1));
    let error = stderr(&out);
    assert!(
        error.starts_with("seawall: config_invalid: ") && error.contains("`local.url`: "),
        "{error}"
    );
    assert_eq!(stdout(&out), "fingerprint: unknown\n");
    let json_out = t.run(&["--json"]);
    assert_eq!(json_out.status.code(), Some(1));
    let json = json_of(&json_out);
    assert_eq!(json["error"], "config_invalid");
    assert!(json["detail"].as_str().unwrap().contains("`local.url`: "));
    assert_eq!(json.get("claims"), None);
    for text in [error, stdout(&json_out)] {
        assert!(!text.contains("192.0.2.1"), "{text}");
    }
    assert!(t.asked().is_empty(), "systemctl ran");
}
