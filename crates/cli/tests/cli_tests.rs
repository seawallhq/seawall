//! Runs the `seawall` binary in a temporary folder of its own. A record is written with
//! `evidence::Writer`, and a fake gateway is a `UnixListener` in a thread of the test. The test
//! user stands for both service users. The tests never touch the real paths, a real gateway or a
//! key of the user.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use evidence::{Event, Kind, State, Writer, ZERO_FINGERPRINT};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};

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
        // Root writes into a read-only folder, so the failure cannot be made this way.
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
        // Root can give a folder to any user, so the owner step cannot fail this way.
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

// ---- scope check ----

const FP: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const FP2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// A fake gateway that takes one connection, saves the request line and answers `response`.
fn fake_gateway(socket: &Path, response: String) -> JoinHandle<String> {
    let listener = UnixListener::bind(socket).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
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

// ---- check ----

fn check(response: String, extra: &[&str]) -> (Output, String) {
    let dir = TempDir::new();
    let socket = dir.path("gw.sock");
    let gateway = fake_gateway(&socket, response);
    let mut args = vec!["check", "--socket", socket.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = run(&args);
    (out, gateway.join().unwrap())
}

fn check_entry(target: &str, check: Option<&str>, state: &str, reason: Option<&str>) -> Value {
    json!({
        "target": target,
        "check": check,
        "state": state,
        "reason": reason,
        "results": [],
        "fingerprint": FP,
    })
}

fn check_response(lines: Vec<Value>) -> String {
    json!({"ok": true, "lines": lines, "fingerprint": FP2}).to_string()
}

#[test]
fn check_all_clean() {
    let response = check_response(vec![
        check_entry("web-1", Some("open-port"), "clean", None),
        check_entry("web-1", Some("ssh-password-login"), "clean", None),
    ]);
    let (out, request) = check(response.clone(), &[]);
    assert_eq!(request, "{\"op\":\"check\"}\n");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("web-1 open-port clean\nweb-1 ssh-password-login clean\nfingerprint: {FP2}\n")
    );

    let (out, _) = check(response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let mut expected: Value = serde_json::from_str(&response).unwrap();
    expected["error"] = Value::Null;
    expected["detail"] = Value::Null;
    assert_eq!(json_of(&out), expected);
}

#[test]
fn check_with_a_finding_and_a_gate_entry() {
    let response = check_response(vec![
        check_entry("web-1", Some("open-port"), "clean", None),
        check_entry("web-1", Some("ssh-password-login"), "finding", None),
        check_entry("db-1", None, "check_failed", Some("unreachable")),
    ]);
    let (out, _) = check(response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "web-1 open-port clean\nweb-1 ssh-password-login finding\ndb-1 - check_failed unreachable\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(stderr(&out), "");

    let (out, _) = check(response, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["lines"][2]["check"], Value::Null);
    assert_eq!(json["fingerprint"], FP2);
}

#[test]
fn check_one_target() {
    let response = check_response(vec![check_entry("web-1", Some("open-port"), "clean", None)]);
    let (out, request) = check(response, &["--target", "web-1"]);
    assert_eq!(request, "{\"op\":\"check\",\"target\":\"web-1\"}\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn check_refused() {
    let response = format!(r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#);
    let (out, _) = check(response.clone(), &["--target", "web-9"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "seawall: check refused: not_in_scope\n");
    assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));

    let (out, _) = check(response, &["--json", "--target", "web-9"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "not_in_scope");
    assert_eq!(json["detail"], Value::Null);
    assert_eq!(json["fingerprint"], FP);

    let (out, _) = check(r#"{"ok":false,"error":"record_failed"}"#.into(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(last_line(&out), "fingerprint: unknown");
    let (out, _) = check(
        r#"{"ok":false,"error":"record_failed"}"#.into(),
        &["--json"],
    );
    assert_eq!(json_of(&out)["fingerprint"], Value::Null);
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

#[test]
fn check_bad_response() {
    let (out, _) = check(r#"{"ok":true,"targets":[]}"#.into(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("bad_response"), "{}", stderr(&out));
    assert_eq!(last_line(&out), "fingerprint: unknown");

    let (out, _) = check("not json".into(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let json = json_of(&out);
    assert_eq!(json["error"], "bad_response");
    assert_eq!(json["fingerprint"], Value::Null);
}

/// A response over the 1 MiB of `scope check` still fits the limit of `check`.
#[test]
fn check_takes_a_response_over_one_mib() {
    let detail = "x".repeat(64 * 1024);
    let lines: Vec<Value> = (0..20)
        .map(|n| {
            let mut entry = check_entry(&format!("web-{n}"), Some("open-port"), "clean", None);
            entry["results"] = json!([{"argument": null, "value": null, "detail": detail}]);
            entry
        })
        .collect();
    let response = check_response(lines);
    assert!(response.len() > 1024 * 1024);
    let (out, _) = check(response, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out).lines().count(), 21);
    assert_eq!(last_line(&out), format!("fingerprint: {FP2}"));
}

// ---- status ----

fn check_event(target: &str, check: &str, state: State, reason: Option<&str>) -> Event {
    Event {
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
    // The first run.
    writer
        .append(&check_event("web-1", "open-port", State::Finding, None))
        .unwrap();
    writer
        .append(&check_event("db-1", "open-port", State::Clean, None))
        .unwrap();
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
    writer
        .append(&check_event("web-1", "open-port", State::Clean, None))
        .unwrap();
    let fp = writer
        .append(&check_event(
            "web-1",
            "account-lock",
            State::CheckFailed,
            Some("read_failed"),
        ))
        .unwrap();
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
            "checks": [
                {"target": "db-1", "check": "open-port", "state": "clean", "reason": null, "seq": 2, "time": "2026-12-18T00:00:00Z"},
                {"target": "web-1", "check": "account-lock", "state": "check_failed", "reason": "read_failed", "seq": 7, "time": "2026-12-18T00:00:00Z"},
                {"target": "web-1", "check": "open-port", "state": "clean", "reason": null, "seq": 6, "time": "2026-12-18T00:00:00Z"},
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
    writer
        .append(&check_event("web-1", "open-port", State::Finding, None))
        .unwrap();
    let fp = writer
        .append(&check_event("web-1", "open-port", State::Clean, None))
        .unwrap();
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

fn plan_response(plan: Value, line: Value) -> String {
    json!({"ok": true, "plan": plan, "lines": [line], "fingerprint": FP2}).to_string()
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
            "web-1 ssh-password-login finding\n\
             plan: {PLAN_ID}\n\
             target: web-1\n\
             finding: ssh-password-login -\n\
             what changes: password login over SSH is turned off\n\
             what can break: a person or a program that signs in with a password can no longer sign in\n\
             health check: ssh_reconnect: a new SSH connection as seawall-read with the pinned host key reads the helper checksum. It does not test other accounts, other services or other clients\n\
             guard delay: 300 seconds: the target reverses the step by itself when the tool does not confirm it within 300 seconds\n\
             reverse: seawall fix reverse {PLAN_ID}, by an approver, restores the state that the helper saved before the step. A failed health check reverses the step by itself\n\
             approve: seawall fix approve {PLAN_ID}, by an approver, before 2026-12-18T12:00:00Z\n\
             fingerprint: {FP2}\n"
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
        text.contains("finding: default-account-unlocked admin\n"),
        "{text}"
    );
    assert!(
        text.contains("what can break: every sign-in as admin stops\n"),
        "{text}"
    );
    assert!(
        text.contains("guard delay: none: the step cannot cut the tool's access\n"),
        "{text}"
    );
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
        &["fix", "approve", PLAN_ID],
        &["fix", "reverse", PLAN_ID],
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
    let mut plan = ssh_plan();
    plan["step"] = json!("reboot");
    let response = plan_response(
        plan,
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

#[test]
fn fix_approve_applied() {
    let response = run_response(
        "applied",
        json!([{"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null, "detail": "ok"}]),
    );
    let (out, request) = ask_gateway(&["fix", "approve", PLAN_ID], response.clone(), &[]);
    assert_eq!(request, json!({"op": "fix_approve", "plan_id": PLAN_ID}));
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        format!(
            "plan: {PLAN_ID}\ntarget: web-1\nstate: applied\nhealth ssh_reconnect passed\nfingerprint: {FP2}\n"
        )
    );
    let (out, _) = ask_gateway(&["fix", "approve", PLAN_ID], response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out), as_printed(&response));
}

#[test]
fn fix_approve_reversed_after_a_failed_health_check() {
    let response = run_response(
        "reversed",
        json!([
            {"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null},
            {"health": "tcp_connect", "argument": "8080", "passed": false, "reason": "connect_failed"},
        ]),
    );
    let (out, _) = ask_gateway(&["fix", "approve", PLAN_ID], response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "plan: {PLAN_ID}\ntarget: web-1\nstate: reversed\nhealth ssh_reconnect passed\nhealth tcp_connect 8080 failed connect_failed\nfingerprint: {FP2}\n"
        )
    );
    assert_eq!(
        stderr(&out),
        format!("seawall: fix approve: plan {PLAN_ID} ended reversed\n")
    );
    let (out, _) = ask_gateway(&["fix", "approve", PLAN_ID], response.clone(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_of(&out), as_printed(&response));
    assert_eq!(stderr(&out), "");
}

#[test]
fn fix_approve_unknown() {
    let (out, _) = ask_gateway(
        &["fix", "approve", PLAN_ID],
        run_response("unknown", json!([])),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("state: unknown\n"));
    assert_eq!(
        stderr(&out),
        format!("seawall: fix approve: plan {PLAN_ID} ended unknown\n")
    );
}

#[test]
fn fix_approve_refusals() {
    for reason in ["not_allowed", "stopped", "plan_expired"] {
        let response = format!(r#"{{"ok":false,"error":"{reason}","fingerprint":"{FP}"}}"#);
        let (out, request) = ask_gateway(&["fix", "approve", PLAN_ID], response.clone(), &[]);
        assert_eq!(request, json!({"op": "fix_approve", "plan_id": PLAN_ID}));
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout(&out), format!("fingerprint: {FP}\n"));
        assert_eq!(
            stderr(&out),
            format!("seawall: fix approve refused: {reason}\n")
        );
        let (out, _) = ask_gateway(&["fix", "approve", PLAN_ID], response, &["--json"]);
        assert_eq!(
            json_of(&out),
            json!({"ok": false, "error": reason, "detail": null, "fingerprint": FP})
        );
    }
}

#[test]
fn fix_approve_record_failed_with_the_plan_state() {
    let response =
        json!({"ok": false, "error": "record_failed", "plan_id": PLAN_ID, "state": "applied"})
            .to_string();
    let (out, _) = ask_gateway(&["fix", "approve", PLAN_ID], response.clone(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!("plan: {PLAN_ID}\nstate: applied\nfingerprint: unknown\n")
    );
    assert_eq!(
        stderr(&out),
        "seawall: fix approve refused: record_failed\n"
    );
    let (out, _) = ask_gateway(&["fix", "approve", PLAN_ID], response, &["--json"]);
    assert_eq!(
        json_of(&out),
        json!({"ok": false, "error": "record_failed", "detail": null, "plan_id": PLAN_ID, "state": "applied", "fingerprint": null})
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
