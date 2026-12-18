//! `seawall`: the command line of Seawall.
//!
//! The M0 commands are `init`, `scope check`, `evidence verify`, `evidence export <dir>` and
//! `evidence anchor <file>`. The M1 commands are `check`, which asks the gateway to run the check
//! files, and `status`, which reads the latest state of each check from the record. The M2
//! commands are `fix plan`, `fix approve`, `fix reverse`, `stop` and `resume`, in `fix.rs`. Every
//! command accepts `--json` and ends by printing the latest fingerprint: `fingerprint: <64 hex>` as the last line of standard output, or
//! `fingerprint: unknown` when the command did not learn it. With `--json`, standard output is
//! one JSON object on one line with `ok`, `error`, `detail`, the fields of the command and
//! `fingerprint`.
//!
//! Exit codes: 0 when the command did what it asked and, for `scope check`, `check` and
//! `status`, every result is `clean`. `fix.rs` gives the exit 0 of the M2 commands. 1 for any
//! other result. 2 for a usage error.

mod fix;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{Gid, Uid, User, fchown};
use rand::Rng;
use serde_json::{Map, Value};
use ssh_key::{Algorithm, LineEnding, PrivateKey};

const DEFAULT_SOCKET: &str = "/run/seawall/gateway.sock";
const DEFAULT_RECORD: &str = "/var/lib/seawall/record";
const DEFAULT_ETC: &str = "/etc/seawall";
const DEFAULT_KEYS: &str = "/var/lib/seawall/keys";
const DEFAULT_GATEWAY_USER: &str = "seawall-gw";
const DEFAULT_EXECUTOR_USER: &str = "seawall-exec";

/// The write timeout of a request to the gateway.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// What a command waits for and takes from the gateway.
struct Limits {
    /// The read timeout of the response.
    read_timeout: Duration,
    /// The longest response line, line feed included.
    max_response: u64,
    /// What the gateway can still be doing after a timeout, and where to look, for the text of
    /// `gateway_unreachable`.
    timeout_hint: &'static str,
}

/// `scope check`: 20 targets, the design size, at the gateway's bound of 30 seconds each, plus a
/// minute, and 1 MiB.
const SCOPE_CHECK_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(660),
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still be checking: seawall evidence verify shows the record",
};

/// `check`: 20 targets at the gateway's bound of 360 seconds each, plus a minute. The size is 20
/// targets × 12 reads × 64 KiB of `detail`, 15 MiB, plus room for the JSON.
const CHECK_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(7260),
    max_response: 16 * 1024 * 1024,
    timeout_hint: "The gateway can still be checking: seawall status shows the states that the \
                   gateway has written so far",
};
/// The wait before the one retry of a record read that failed.
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// The command line of Seawall.
#[derive(Debug, Parser)]
#[command(name = "seawall", about = "The command line of Seawall")]
struct Cli {
    /// Print one JSON object on one line instead of text lines.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the installation identifier and the two SSH key pairs.
    Init {
        /// The configuration folder, which gets the file `installation`.
        #[arg(long, default_value = DEFAULT_ETC)]
        etc: PathBuf,
        /// The key folder, which gets `gw/read`, `exec/write`, `read.pub` and `write.pub`.
        #[arg(long, default_value = DEFAULT_KEYS)]
        keys: PathBuf,
        /// The record folder, read for the fingerprint.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
        /// The user of the gateway service, owner of the read key.
        #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
        gateway_user: String,
        /// The user of the executor service, owner of the write key.
        #[arg(long, default_value = DEFAULT_EXECUTOR_USER)]
        executor_user: String,
    },
    /// Ask the gateway about the scope.
    Scope {
        #[command(subcommand)]
        command: ScopeCommand,
    },
    /// Read the record.
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
    /// Ask the gateway to run the check files against each target, or the one named.
    Check {
        /// The name of one target. Without it, every target of the scope file.
        #[arg(long)]
        target: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Print the latest state of each check and target from the record.
    Status {
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
    /// Plan, approve or reverse the fix of a finding.
    Fix {
        #[command(subcommand)]
        command: FixCommand,
    },
    /// Make the gateway refuse new plans and finish no further steps of running ones.
    Stop {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Clear a stop. Only a person in the approvers group can run it.
    Resume {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum FixCommand {
    /// Plan the fix of one finding and print the fix card.
    Plan {
        /// The name of the target of the finding.
        target: String,
        /// The check id of the finding.
        check: String,
        /// The argument of the finding, as in `seawall check --json`. Leave it out for a check
        /// file with no argument.
        argument: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Approve a pending plan and apply it. Only a person in the approvers group can run it.
    Approve {
        /// The plan id.
        plan: String,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Reverse a plan. Only a person in the approvers group can run it.
    Reverse {
        /// The plan id.
        plan: String,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ScopeCommand {
    /// Check that each target, or the one named, answers with its pinned host key and the
    /// shipped helper.
    Check {
        /// The name of one target. Without it, every target of the scope file.
        target: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum EvidenceCommand {
    /// Check the chain of the record.
    Verify {
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
    /// Copy the record files to a new folder and check the copy.
    Export {
        /// The folder to create. It must not exist.
        dir: PathBuf,
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
    /// Write the last fingerprint of the record to a file, to keep off the machine.
    Anchor {
        /// The anchor file, replaced whole.
        file: PathBuf,
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
}

/// The result of a command, before it is printed.
#[derive(Debug)]
struct Outcome {
    /// The JSON object without `fingerprint`. It always has `ok`.
    json: Map<String, Value>,
    /// The text lines for standard output, before the fingerprint line.
    lines: Vec<String>,
    /// The text for standard error, printed as `seawall: <text>`.
    error_text: Option<String>,
    /// The latest fingerprint, when the command learnt it.
    fingerprint: Option<String>,
    /// The exit code.
    code: u8,
}

impl Outcome {
    fn success(
        fields: Vec<(&str, Value)>,
        lines: Vec<String>,
        fingerprint: Option<String>,
    ) -> Self {
        let mut json = Map::new();
        json.insert("ok".into(), Value::Bool(true));
        for (key, value) in fields {
            json.insert(key.into(), value);
        }
        Outcome {
            json,
            lines,
            error_text: None,
            fingerprint,
            code: 0,
        }
    }

    fn failure(error: &str, detail: String, fingerprint: Option<String>) -> Self {
        let mut json = Map::new();
        json.insert("ok".into(), Value::Bool(false));
        json.insert("error".into(), Value::from(error));
        json.insert("detail".into(), Value::from(detail.as_str()));
        Outcome {
            json,
            lines: Vec::new(),
            error_text: Some(format!("{error}: {detail}")),
            fingerprint,
            code: 1,
        }
    }

    /// The JSON line: the object with any missing `error` and `detail` set to null, and
    /// `fingerprint` the fingerprint or null.
    fn json_line(&self) -> String {
        let mut json = self.json.clone();
        for key in ["error", "detail"] {
            json.entry(key).or_insert(Value::Null);
        }
        json.insert(
            "fingerprint".into(),
            self.fingerprint.as_deref().map_or(Value::Null, Value::from),
        );
        Value::Object(json).to_string()
    }

    fn print(&self, as_json: bool) {
        let mut out = io::stdout().lock();
        // A closed standard output leaves nothing to report the error to.
        if as_json {
            let _ = writeln!(out, "{}", self.json_line());
            return;
        }
        if let Some(text) = &self.error_text {
            eprintln!("seawall: {text}");
        }
        for line in &self.lines {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(
            out,
            "fingerprint: {}",
            self.fingerprint.as_deref().unwrap_or("unknown")
        );
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Init {
            etc,
            keys,
            record,
            gateway_user,
            executor_user,
        } => init(&etc, &keys, &record, &gateway_user, &executor_user),
        Command::Scope {
            command: ScopeCommand::Check { target, socket },
        } => scope_check(&socket, target.as_deref()),
        Command::Evidence { command } => match command {
            EvidenceCommand::Verify { record } => evidence_verify(&record),
            EvidenceCommand::Export { dir, record } => evidence_export(&record, &dir),
            EvidenceCommand::Anchor { file, record } => evidence_anchor(&record, &file),
        },
        Command::Check { target, socket } => check(&socket, target.as_deref()),
        Command::Status { record } => status(&record),
        Command::Fix { command } => match command {
            FixCommand::Plan {
                target,
                check,
                argument,
                socket,
            } => fix::plan(&socket, &target, &check, argument.as_deref()),
            FixCommand::Approve { plan, socket } => fix::approve(&socket, &plan),
            FixCommand::Reverse { plan, socket } => fix::reverse(&socket, &plan),
        },
        Command::Stop { socket } => fix::stop(&socket),
        Command::Resume { socket } => fix::resume(&socket),
    };
    outcome.print(cli.json);
    ExitCode::from(outcome.code)
}

// ---- The record ----

/// The reason for an error of the record.
fn record_reason(e: &evidence::Error) -> &'static str {
    match e {
        evidence::Error::Io(_) => "record_io",
        evidence::Error::BrokenChain { .. } => "record_broken",
        evidence::Error::Malformed { .. } | evidence::Error::StateNotAllowed { .. } => {
            "record_malformed"
        }
    }
}

fn record_failure(e: &evidence::Error) -> Outcome {
    Outcome::failure(record_reason(e), e.to_string(), None)
}

/// `verify_chain` on the record, once more after a short wait when it fails. The gateway can be
/// in the middle of an append, so a first read can meet a line that is not finished.
fn verify_twice(record: &Path) -> Result<String, evidence::Error> {
    match evidence::verify_chain(record) {
        Ok(fp) => Ok(fp),
        Err(_) => {
            thread::sleep(RETRY_DELAY);
            evidence::verify_chain(record)
        }
    }
}

fn evidence_verify(record: &Path) -> Outcome {
    match verify_twice(record) {
        Ok(fp) => Outcome::success(vec![], vec!["record: whole".into()], Some(fp)),
        Err(e) => record_failure(&e),
    }
}

fn evidence_anchor(record: &Path, file: &Path) -> Outcome {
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

fn evidence_export(record: &Path, dir: &Path) -> Outcome {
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

// ---- scope check ----

fn scope_check(socket: &Path, target: Option<&str>) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("scope_check"));
    if let Some(name) = target {
        request.insert("target".into(), Value::from(name));
    }
    ask(socket, request, &SCOPE_CHECK_LIMITS, scope_outcome)
}

// ---- check ----

fn check(socket: &Path, target: Option<&str>) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("check"));
    if let Some(name) = target {
        request.insert("target".into(), Value::from(name));
    }
    ask(socket, request, &CHECK_LIMITS, check_outcome)
}

// ---- scope check and check ----

/// Sends the request and turns the response line into an outcome with `outcome`.
fn ask(
    socket: &Path,
    request: Map<String, Value>,
    limits: &Limits,
    outcome: impl FnOnce(&[u8]) -> Outcome,
) -> Outcome {
    match exchange(socket, &Value::Object(request).to_string(), limits) {
        Ok(Response::Line(line)) => outcome(&line),
        Ok(Response::TooLong) => Outcome::failure(
            "bad_response",
            format!("the response is longer than {} bytes", limits.max_response),
            None,
        ),
        Err(e) => Outcome::failure("gateway_unreachable", e, None),
    }
}

enum Response {
    /// The response line without its line feed.
    Line(Vec<u8>),
    /// A response over the size limit.
    TooLong,
}

/// Sends one request line and reads one response line. An error is the text for
/// `gateway_unreachable`.
fn exchange(socket: &Path, request: &str, limits: &Limits) -> Result<Response, String> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to {}: {e}", socket.display()))?;
    let io_err = |e: io::Error| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            format!("no answer in time: {e}. {}", limits.timeout_hint)
        }
        _ => format!("the connection failed: {e}"),
    };
    stream
        .set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(io_err)?;
    stream
        .set_read_timeout(Some(limits.read_timeout))
        .map_err(io_err)?;
    (&stream)
        .write_all(format!("{request}\n").as_bytes())
        .map_err(io_err)?;
    let mut reader = BufReader::new((&stream).take(limits.max_response));
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).map_err(io_err)?;
    if line.pop() == Some(b'\n') {
        Ok(Response::Line(line))
    } else if line.len() as u64 + 1 >= limits.max_response {
        Ok(Response::TooLong)
    } else {
        Err("the gateway closed the connection before it answered".into())
    }
}

/// The outcome of a `scope_check` response line.
fn scope_outcome(line: &[u8]) -> Outcome {
    let response = match parse_response(line, "targets", check_scope_item) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    if let Some(outcome) = refusal(&response, "scope check") {
        return outcome;
    }
    let mut lines = Vec::new();
    let mut all_clean = true;
    for item in entries(&response, "targets") {
        let name = str_of(item.get("target"));
        let state = str_of(item.get("state"));
        all_clean &= state == "clean";
        lines.push(with_reason(format!("{name} {state}"), item));
    }
    gateway_outcome(response, lines, all_clean)
}

/// The outcome of a `check` response line.
fn check_outcome(line: &[u8]) -> Outcome {
    let response = match parse_response(line, "lines", check_check_item) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    if let Some(outcome) = refusal(&response, "check") {
        return outcome;
    }
    let mut lines = Vec::new();
    let mut all_clean = true;
    for item in entries(&response, "lines") {
        all_clean &= str_of(item.get("state")) == "clean";
        lines.push(check_line(item));
    }
    gateway_outcome(response, lines, all_clean)
}

/// The text line of an entry of `lines` in a `check` or `fix_plan` response:
/// `<target> <check> <state> [<reason>]`.
fn check_line(item: &Value) -> String {
    let name = str_of(item.get("target"));
    // A gate entry has no check id. `-` keeps four columns and is never a check id.
    let check = item.get("check").and_then(Value::as_str).unwrap_or("-");
    let state = str_of(item.get("state"));
    with_reason(format!("{name} {check} {state}"), item)
}

/// The outcome of a refusal of the gateway, or `None` when `ok` is true.
fn refusal(response: &Map<String, Value>, command: &str) -> Option<Outcome> {
    if response.get("ok") != Some(&Value::Bool(false)) {
        return None;
    }
    let error = str_of(response.get("error"));
    Some(Outcome {
        json: response.clone(),
        lines: Vec::new(),
        error_text: Some(format!("{command} refused: {error}")),
        fingerprint: response_fingerprint(response),
        code: 1,
    })
}

/// The outcome of an accepted response: the response is the JSON, and the exit code is 0 only
/// when every entry is `clean`.
fn gateway_outcome(response: Map<String, Value>, lines: Vec<String>, all_clean: bool) -> Outcome {
    let fingerprint = response_fingerprint(&response);
    Outcome {
        json: response,
        lines,
        error_text: None,
        fingerprint,
        code: if all_clean { 0 } else { 1 },
    }
}

fn response_fingerprint(response: &Map<String, Value>) -> Option<String> {
    response
        .get("fingerprint")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The entries of the array `list` of a response.
fn entries<'a>(response: &'a Map<String, Value>, list: &str) -> impl Iterator<Item = &'a Value> {
    response
        .get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The value as a string, or "" when it is missing or not a string.
fn str_of(value: Option<&Value>) -> &str {
    value.and_then(Value::as_str).unwrap_or_default()
}

/// The text line, with ` <reason>` added when the entry has a string reason.
fn with_reason(text: String, item: &Value) -> String {
    match item.get("reason").and_then(Value::as_str) {
        Some(reason) => format!("{text} {reason}"),
        None => text,
    }
}

/// Parses a gateway response and checks its form: the form of `parse_gateway`, and in an accepted
/// response an array `list` whose entries pass `check_item`. An error is the text for
/// `bad_response`.
fn parse_response(
    line: &[u8],
    list: &str,
    check_item: fn(&Value) -> Result<(), String>,
) -> Result<Map<String, Value>, String> {
    let map = parse_gateway(line)?;
    if map.get("ok") == Some(&Value::Bool(false)) {
        return Ok(map);
    }
    check_list(&map, list, check_item)?;
    Ok(map)
}

/// Checks that `list` is an array whose entries pass `check_item`.
fn check_list(
    map: &Map<String, Value>,
    list: &str,
    check_item: fn(&Value) -> Result<(), String>,
) -> Result<(), String> {
    let Some(items) = map.get(list).and_then(Value::as_array) else {
        return Err(format!("the response has no {list} array"));
    };
    items.iter().try_for_each(check_item)
}

/// Parses a gateway response and checks the form of every response: a bool `ok`, a
/// `fingerprint` of 64 lower-case hex when there is one, a string `error` in a refusal, and a
/// `fingerprint` in an accepted response. An error is the text for `bad_response`.
fn parse_gateway(line: &[u8]) -> Result<Map<String, Value>, String> {
    let value: Value =
        serde_json::from_slice(line).map_err(|e| format!("the response is not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("the response is not a JSON object".into());
    };
    let Some(ok) = map.get("ok").and_then(Value::as_bool) else {
        return Err("the response has no bool ok".into());
    };
    if let Some(fp) = map.get("fingerprint")
        && !is_fingerprint(fp)
    {
        return Err("the response's fingerprint is not 64 lower-case hex".into());
    }
    if !ok {
        if !map.get("error").is_some_and(Value::is_string) {
            return Err("a refusal has no string error".into());
        }
        return Ok(map);
    }
    if !map.contains_key("fingerprint") {
        return Err("the response has no fingerprint".into());
    }
    Ok(map)
}

/// True when the field `key` is missing, a string or null.
fn string_or_null(item: &Map<String, Value>, key: &str) -> bool {
    item.get(key).is_none_or(|v| v.is_string() || v.is_null())
}

/// An entry of `targets` in a `scope_check` response.
fn check_scope_item(item: &Value) -> Result<(), String> {
    let Value::Object(item) = item else {
        return Err("a target is not a JSON object".into());
    };
    if !item.get("target").is_some_and(Value::is_string)
        || !item.get("state").is_some_and(Value::is_string)
    {
        return Err("a target has no string target or state".into());
    }
    if !string_or_null(item, "reason") {
        return Err("a target's reason is not a string or null".into());
    }
    if item
        .get("fingerprint")
        .is_some_and(|fp| !is_fingerprint(fp))
    {
        return Err("a target's fingerprint is not 64 lower-case hex".into());
    }
    Ok(())
}

/// An entry of `lines` in a `check` response. `results` is passed through and not checked.
fn check_check_item(item: &Value) -> Result<(), String> {
    let Value::Object(item) = item else {
        return Err("a line is not a JSON object".into());
    };
    if !item.get("target").is_some_and(Value::is_string)
        || !item.get("state").is_some_and(Value::is_string)
    {
        return Err("a line has no string target or state".into());
    }
    if !item
        .get("check")
        .is_some_and(|c| c.is_string() || c.is_null())
    {
        return Err("a line's check is not a string or null".into());
    }
    if !string_or_null(item, "reason") {
        return Err("a line's reason is not a string or null".into());
    }
    Ok(())
}

fn is_fingerprint(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

// ---- status ----

/// The latest state of one check on one target, from its record line.
#[derive(Debug, PartialEq)]
struct CheckState {
    state: String,
    reason: Option<String>,
    seq: Value,
    time: Value,
}

/// The latest line of each pair of target and check id, sorted by target and then check id.
#[derive(Debug, Default)]
struct Latest(BTreeMap<(String, String), CheckState>);

impl Latest {
    /// Keeps the line when it is the result of one check file on one target: kind `check`,
    /// component `gateway`, action `check`, a string `target` and a string `outputs.check`. A
    /// later line of the same pair replaces the earlier one. A reason that is not a string counts
    /// as null.
    fn add(&mut self, line: &Value) {
        let is = |key: &str, want: &str| line.get(key).and_then(Value::as_str) == Some(want);
        if !(is("kind", "check") && is("component", "gateway") && is("action", "check")) {
            return;
        }
        let (Some(target), Some(check), Some(state)) = (
            line.get("target").and_then(Value::as_str),
            line.pointer("/outputs/check").and_then(Value::as_str),
            line.get("state").and_then(Value::as_str),
        ) else {
            return;
        };
        self.0.insert(
            (target.to_string(), check.to_string()),
            CheckState {
                state: state.to_string(),
                reason: line
                    .pointer("/outputs/reason")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                seq: line.get("seq").cloned().unwrap_or(Value::Null),
                time: line.get("time").cloned().unwrap_or(Value::Null),
            },
        );
    }

    /// The outcome: one line per pair, exit 0 when every pair is `clean`.
    fn outcome(self, fingerprint: String) -> Outcome {
        let mut lines = Vec::new();
        let mut checks = Vec::new();
        let mut all_clean = true;
        for ((target, check), entry) in self.0 {
            all_clean &= entry.state == "clean";
            let text = format!("{target} {check} {}", entry.state);
            lines.push(match &entry.reason {
                Some(reason) => format!("{text} {reason}"),
                None => text,
            });
            let mut item = Map::new();
            item.insert("target".into(), Value::from(target));
            item.insert("check".into(), Value::from(check));
            item.insert("state".into(), Value::from(entry.state));
            item.insert(
                "reason".into(),
                entry.reason.map_or(Value::Null, Value::from),
            );
            item.insert("seq".into(), entry.seq);
            item.insert("time".into(), entry.time);
            checks.push(Value::Object(item));
        }
        let mut outcome = Outcome::success(
            vec![("checks", Value::from(checks))],
            lines,
            Some(fingerprint),
        );
        outcome.code = if all_clean { 0 } else { 1 };
        outcome
    }
}

/// Reads the record in one pass with `read_chain`, once more after a short wait when it fails,
/// and prints the latest state of each check and target.
fn status(record: &Path) -> Outcome {
    let read = || {
        let mut latest = Latest::default();
        evidence::read_chain(record, |line| latest.add(&line)).map(|fp| (latest, fp))
    };
    let result = read().or_else(|_| {
        thread::sleep(RETRY_DELAY);
        read()
    });
    match result {
        Ok((latest, fp)) => latest.outcome(fp),
        Err(e) => record_failure(&e),
    }
}

// ---- init ----

/// What `init` created, so a failed run can remove it.
enum Created {
    Dir(PathBuf),
    File(PathBuf),
}

fn init(
    etc: &Path,
    keys: &Path,
    record: &Path,
    gateway_user: &str,
    executor_user: &str,
) -> Outcome {
    let gw = match lookup_user(gateway_user) {
        Ok(user) => user,
        Err(outcome) => return outcome,
    };
    let exec = match lookup_user(executor_user) {
        Ok(user) => user,
        Err(outcome) => return outcome,
    };
    let installation = etc.join("installation");
    for path in [
        installation.clone(),
        keys.join("gw"),
        keys.join("exec"),
        keys.join("read.pub"),
        keys.join("write.pub"),
    ] {
        if fs::symlink_metadata(&path).is_ok() {
            return Outcome::failure(
                "already_initialised",
                format!("{} exists already", path.display()),
                None,
            );
        }
    }
    let mut created = Vec::new();
    let written = match write_install(&mut created, etc, keys, &installation, gw, exec) {
        Ok(written) => written,
        Err(e) => {
            // Remove what this run created, in reverse order, so a rerun starts clean.
            for item in created.iter().rev() {
                let _ = match item {
                    Created::Dir(path) => fs::remove_dir(path),
                    Created::File(path) => fs::remove_file(path),
                };
            }
            return Outcome::failure("io_error", e, None);
        }
    };
    let (id, read_pub, write_pub) = written;
    // The installation is done even when the record does not verify: `evidence verify` reports
    // the record.
    let (fingerprint, detail) = match fs::symlink_metadata(record) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (Some(evidence::ZERO_FINGERPRINT.to_string()), None)
        }
        _ => match verify_twice(record) {
            Ok(fp) => (Some(fp), None),
            Err(e) => (None, Some(format!("{}: {e}", record_reason(&e)))),
        },
    };
    let mut outcome = Outcome::success(
        vec![
            ("installation", Value::from(id.as_str())),
            ("read_key", Value::from(read_pub.as_str())),
            ("write_key", Value::from(write_pub.as_str())),
            ("detail", detail.map_or(Value::Null, Value::from)),
        ],
        vec![
            format!("installation: {id}"),
            format!("read key: {read_pub}"),
            format!("write key: {write_pub}"),
        ],
        fingerprint,
    );
    if let Some(Value::String(text)) = outcome.json.get("detail") {
        outcome.error_text = Some(text.clone());
    }
    outcome
}

/// A service user: its uid and its primary group.
#[derive(Clone, Copy)]
struct Owner {
    uid: Uid,
    gid: Gid,
}

fn lookup_user(name: &str) -> Result<Owner, Outcome> {
    match User::from_name(name) {
        Ok(Some(user)) => Ok(Owner {
            uid: user.uid,
            gid: user.gid,
        }),
        Ok(None) => Err(Outcome::failure(
            "unknown_user",
            format!("no user {name}"),
            None,
        )),
        Err(e) => Err(Outcome::failure(
            "io_error",
            format!("cannot look up the user {name}: {e}"),
            None,
        )),
    }
}

/// Writes the keys and then the installation identifier. Returns the identifier and the two
/// public key lines. Each thing it creates goes into `created` as soon as it exists.
fn write_install(
    created: &mut Vec<Created>,
    etc: &Path,
    keys: &Path,
    installation: &Path,
    gw: Owner,
    exec: Owner,
) -> Result<(String, String, String), String> {
    let dir_mode = Mode::from_bits_truncate(0o755);
    create_dirs(created, etc, dir_mode).map_err(at(etc))?;
    create_dirs(created, keys, dir_mode).map_err(at(keys))?;

    let private_mode = Mode::from_bits_truncate(0o600);
    let public_mode = Mode::from_bits_truncate(0o644);
    let key_dir_mode = Mode::from_bits_truncate(0o700);
    let mut public_lines = Vec::new();
    for (owner, folder, name, comment) in [
        (gw, "gw", "read", "seawall-read"),
        (exec, "exec", "write", "seawall-write"),
    ] {
        let folder = keys.join(folder);
        create_dir(created, &folder, key_dir_mode, Some(owner)).map_err(at(&folder))?;
        let mut key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|e| format!("cannot make the {name} key: {e}"))?;
        key.set_comment(comment);
        let private = key
            .to_openssh(LineEnding::LF)
            .map_err(|e| format!("cannot encode the {name} key: {e}"))?;
        let path = folder.join(name);
        create_file(
            created,
            &path,
            private_mode,
            Some(owner),
            private.as_bytes(),
        )
        .map_err(at(&path))?;
        sync_dir(&folder).map_err(at(&folder))?;
        let public = key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("cannot encode the {name} public key: {e}"))?;
        let path = keys.join(format!("{name}.pub"));
        create_file(
            created,
            &path,
            public_mode,
            None,
            format!("{public}\n").as_bytes(),
        )
        .map_err(at(&path))?;
        public_lines.push(public);
    }
    sync_dir(keys).map_err(at(keys))?;

    // The identifier goes last, so the file marks a finished init.
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let id = uuid_v4(bytes);
    create_file(
        created,
        installation,
        public_mode,
        None,
        format!("{id}\n").as_bytes(),
    )
    .map_err(at(installation))?;
    sync_dir(etc).map_err(at(etc))?;
    let write_pub = public_lines.pop().unwrap_or_default();
    let read_pub = public_lines.pop().unwrap_or_default();
    Ok((id, read_pub, write_pub))
}

/// Maps an I/O error to a text that names the path.
fn at(path: &Path) -> impl Fn(io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

/// A UUID version 4 in lower case from 16 random bytes.
fn uuid_v4(mut b: [u8; 16]) -> String {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Creates `dir` and its missing parents with `mode`, recording each folder it creates.
fn create_dirs(created: &mut Vec<Created>, dir: &Path, mode: Mode) -> io::Result<()> {
    let mut missing = Vec::new();
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() || fs::symlink_metadata(ancestor).is_ok() {
            break;
        }
        missing.push(ancestor);
    }
    for folder in missing.into_iter().rev() {
        create_dir(created, folder, mode, None)?;
        sync_dir(parent_of(folder))?;
    }
    Ok(())
}

/// Creates one folder, records it, sets its mode with `fchmod` so the umask cannot change it, and
/// its owner when one is given. The folder is recorded straight after it is made, so a failed
/// later step leaves it for the rollback.
fn create_dir(
    created: &mut Vec<Created>,
    dir: &Path,
    mode: Mode,
    owner: Option<Owner>,
) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(dir)?;
    created.push(Created::Dir(dir.to_path_buf()));
    let f = File::open(dir)?;
    if let Some(owner) = owner {
        fchown(&f, Some(owner.uid), Some(owner.gid))?;
    }
    fchmod(&f, mode)?;
    Ok(())
}

/// Creates a new file with `O_CREAT | O_EXCL`, records it, sets its owner and mode, writes it
/// and syncs it.
fn create_file(
    created: &mut Vec<Created>,
    path: &Path,
    mode: Mode,
    owner: Option<Owner>,
    contents: &[u8],
) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    created.push(Created::File(path.to_path_buf()));
    if let Some(owner) = owner {
        fchown(&f, Some(owner.uid), Some(owner.gid))?;
    }
    fchmod(&f, mode)?;
    f.write_all(contents)?;
    f.sync_all()
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("seawall").chain(args.iter().copied()))
    }

    #[test]
    fn json_goes_before_or_after_the_command_words() {
        let commands: [&[&str]; 14] = [
            &["init"],
            &["scope", "check", "web-1"],
            &["check"],
            &["check", "--target", "web-1"],
            &["status"],
            &["evidence", "verify"],
            &["evidence", "export", "out"],
            &["evidence", "anchor", "anchor.txt"],
            &["fix", "plan", "web-1", "ssh-password-login"],
            &["fix", "plan", "web-1", "default-account-unlocked", "admin"],
            &["fix", "approve", "p0123456789abcdef"],
            &["fix", "reverse", "p0123456789abcdef"],
            &["stop"],
            &["resume"],
        ];
        for words in commands {
            let mut before = vec!["--json"];
            before.extend_from_slice(words);
            let mut after = words.to_vec();
            after.push("--json");
            for args in [before, after] {
                let cli = parse(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
                assert!(cli.json, "{args:?}");
            }
            assert!(!parse(words).unwrap().json);
        }
    }

    #[test]
    fn parser_refuses_bad_command_lines() {
        for args in [
            &["frobnicate"][..],
            &["evidence", "export"],
            &["evidence", "anchor"],
            &["scope"],
            &["check", "web-1"],
            &["check", "--target"],
            &["status", "web-1"],
            &["fix"],
            &["fix", "plan"],
            &["fix", "plan", "web-1"],
            &["fix", "plan", "web-1", "open-port", "8080", "extra"],
            &["fix", "approve"],
            &["fix", "reverse"],
            &["fix", "approve", "p1", "p2"],
            &["stop", "now"],
            &["resume", "now"],
            &[],
        ] {
            let err = parse(args).expect_err(&format!("{args:?}"));
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn scope_check_defaults() {
        let cli = parse(&["scope", "check"]).unwrap();
        let Command::Scope {
            command: ScopeCommand::Check { target, socket },
        } = cli.command
        else {
            panic!("not scope check");
        };
        assert_eq!(target, None);
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
    }

    #[test]
    fn check_parses_with_and_without_target() {
        let Command::Check { target, socket } = parse(&["check"]).unwrap().command else {
            panic!("not check");
        };
        assert_eq!(target, None);
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        let Command::Check { target, .. } = parse(&["check", "--target", "web-1"]).unwrap().command
        else {
            panic!("not check");
        };
        assert_eq!(target.as_deref(), Some("web-1"));
    }

    #[test]
    fn fix_plan_parses_with_and_without_an_argument() {
        let Command::Fix {
            command:
                FixCommand::Plan {
                    target,
                    check,
                    argument,
                    socket,
                },
        } = parse(&["fix", "plan", "web-1", "ssh-password-login"])
            .unwrap()
            .command
        else {
            panic!("not fix plan");
        };
        assert_eq!(
            (target.as_str(), check.as_str(), argument),
            ("web-1", "ssh-password-login", None)
        );
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        let Command::Fix {
            command: FixCommand::Plan { argument, .. },
        } = parse(&["fix", "plan", "web-1", "default-account-unlocked", "admin"])
            .unwrap()
            .command
        else {
            panic!("not fix plan");
        };
        assert_eq!(argument.as_deref(), Some("admin"));
    }

    #[test]
    fn fix_approve_reverse_stop_and_resume_parse() {
        let Command::Fix {
            command: FixCommand::Approve { plan, socket },
        } = parse(&["fix", "approve", "p1", "--socket", "gw.sock"])
            .unwrap()
            .command
        else {
            panic!("not fix approve");
        };
        assert_eq!((plan.as_str(), socket), ("p1", PathBuf::from("gw.sock")));
        let Command::Fix {
            command: FixCommand::Reverse { plan, .. },
        } = parse(&["fix", "reverse", "p2"]).unwrap().command
        else {
            panic!("not fix reverse");
        };
        assert_eq!(plan, "p2");
        let Command::Stop { socket } = parse(&["stop"]).unwrap().command else {
            panic!("not stop");
        };
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        assert!(matches!(
            parse(&["resume"]).unwrap().command,
            Command::Resume { .. }
        ));
    }

    #[test]
    fn status_defaults() {
        let Command::Status { record } = parse(&["status"]).unwrap().command else {
            panic!("not status");
        };
        assert_eq!(record, PathBuf::from(DEFAULT_RECORD));
    }

    #[test]
    fn uuid_is_version_4() {
        for bytes in [[0u8; 16], [0xffu8; 16], [0x5au8; 16]] {
            let id = uuid_v4(bytes);
            assert_eq!(id.len(), 36, "{id}");
            assert_eq!(&id[14..15], "4", "{id}");
            assert!(["8", "9", "a", "b"].contains(&&id[19..20]), "{id}");
            assert_eq!(id, id.to_lowercase());
            for i in [8, 13, 18, 23] {
                assert_eq!(&id[i..i + 1], "-", "{id}");
            }
        }
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        let id = uuid_v4(bytes);
        assert_eq!(&id[14..15], "4");
    }

    fn outcome(line: &str) -> Outcome {
        scope_outcome(line.as_bytes())
    }

    #[test]
    fn scope_response_with_targets() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"fingerprint":"{FP}"}},{{"target":"db-1","state":"refused","reason":"host_key_mismatch","fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, ["web-1 clean", "db-1 refused host_key_mismatch"]);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(o.error_text, None);
    }

    #[test]
    fn scope_response_all_clean_as_the_gateway_sends() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[{{"target":"web-1","state":"clean","reason":null,"fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 0);
        assert_eq!(o.lines, ["web-1 clean"]);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["detail"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
        assert_eq!(json["targets"][0]["fingerprint"], FP);
    }

    #[test]
    fn scope_response_with_no_target() {
        let o = outcome(&format!(
            r#"{{"ok":true,"targets":[],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
    }

    #[test]
    fn scope_refusal_with_a_fingerprint() {
        let o = outcome(&format!(
            r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(
            o.error_text.as_deref(),
            Some("scope check refused: not_in_scope")
        );
    }

    #[test]
    fn scope_record_failed_has_no_fingerprint() {
        let o = outcome(r#"{"ok":false,"error":"record_failed"}"#);
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint, None);
        assert_eq!(
            o.json_line(),
            r#"{"detail":null,"error":"record_failed","fingerprint":null,"ok":false}"#
        );
    }

    #[test]
    fn bad_scope_responses() {
        let bad_item =
            |item: &str| format!(r#"{{"ok":true,"targets":[{item}],"fingerprint":"{FP}"}}"#);
        for line in [
            "not json".to_string(),
            "[]".into(),
            format!(r#"{{"targets":[],"fingerprint":"{FP}"}}"#),
            r#"{"ok":"yes"}"#.into(),
            r#"{"ok":false,"error":"x","fingerprint":"ABC"}"#.into(),
            format!(
                r#"{{"ok":false,"error":"x","fingerprint":"{}"}}"#,
                FP.to_uppercase()
            ),
            r#"{"ok":false,"error":"x","fingerprint":null}"#.into(),
            r#"{"ok":false}"#.into(),
            r#"{"ok":true,"targets":[]}"#.into(),
            format!(r#"{{"ok":true,"fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"targets":{{}},"fingerprint":"{FP}"}}"#),
            bad_item(r#""web-1""#),
            bad_item(r#"{"state":"clean"}"#),
            bad_item(r#"{"target":"web-1"}"#),
            bad_item(r#"{"target":1,"state":"clean"}"#),
            bad_item(r#"{"target":"web-1","state":"clean","reason":3}"#),
            bad_item(r#"{"target":"web-1","state":"clean","fingerprint":"0"}"#),
        ] {
            let o = outcome(&line);
            assert_eq!(o.code, 1, "{line}");
            assert_eq!(o.json["error"], "bad_response", "{line}");
            assert_eq!(o.fingerprint, None, "{line}");
            let json: Value = serde_json::from_str(&o.json_line()).unwrap();
            assert_eq!(json["fingerprint"], Value::Null, "{line}");
        }
    }

    fn check_line(item: &str) -> Outcome {
        check_outcome(format!(r#"{{"ok":true,"lines":[{item}],"fingerprint":"{FP}"}}"#).as_bytes())
    }

    #[test]
    fn check_response_with_a_finding_and_a_gate_entry() {
        let o = check_outcome(
            format!(
                r#"{{"ok":true,"lines":[{{"target":"web-1","check":"ssh-password-login","state":"finding","reason":null,"results":[],"fingerprint":"{FP}"}},{{"target":"web-1","check":"open-port","state":"check_failed","reason":"read_failed","results":[{{"argument":null}}],"fingerprint":"{FP}"}},{{"target":"db-1","check":null,"state":"refused","reason":"host_key_mismatch","results":[],"fingerprint":"{FP}"}}],"fingerprint":"{FP}"}}"#
            )
            .as_bytes(),
        );
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                "web-1 ssh-password-login finding",
                "web-1 open-port check_failed read_failed",
                "db-1 - refused host_key_mismatch",
            ]
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(o.error_text, None);
        assert_eq!(o.json["lines"][1]["results"][0]["argument"], Value::Null);
    }

    #[test]
    fn check_response_all_clean() {
        let o = check_line(&format!(
            r#"{{"target":"web-1","check":"open-port","state":"clean","reason":null,"results":[],"fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 0);
        assert_eq!(o.lines, ["web-1 open-port clean"]);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["detail"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
    }

    #[test]
    fn check_response_with_no_line() {
        let o =
            check_outcome(format!(r#"{{"ok":true,"lines":[],"fingerprint":"{FP}"}}"#).as_bytes());
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
    }

    #[test]
    fn check_refusals() {
        let o = check_outcome(
            format!(r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#).as_bytes(),
        );
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(o.error_text.as_deref(), Some("check refused: not_in_scope"));

        let o = check_outcome(br#"{"ok":false,"error":"record_failed"}"#);
        assert_eq!(o.code, 1);
        assert_eq!(o.fingerprint, None);
        assert_eq!(
            o.json_line(),
            r#"{"detail":null,"error":"record_failed","fingerprint":null,"ok":false}"#
        );
    }

    #[test]
    fn bad_check_responses() {
        for line in [
            r#"{"ok":true,"lines":[]}"#.to_string(),
            format!(r#"{{"ok":true,"targets":[],"fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"lines":{{}},"fingerprint":"{FP}"}}"#),
            r#"{"ok":false}"#.into(),
        ]
        .into_iter()
        .chain(
            [
                r#""web-1""#,
                r#"{"check":"a","state":"clean"}"#,
                r#"{"target":"web-1","check":"a"}"#,
                r#"{"target":"web-1","state":"clean"}"#,
                r#"{"target":"web-1","check":1,"state":"clean"}"#,
                r#"{"target":2,"check":"a","state":"clean"}"#,
                r#"{"target":"web-1","check":"a","state":"clean","reason":3}"#,
            ]
            .map(|item| format!(r#"{{"ok":true,"lines":[{item}],"fingerprint":"{FP}"}}"#)),
        ) {
            let o = check_outcome(line.as_bytes());
            assert_eq!(o.code, 1, "{line}");
            assert_eq!(o.json["error"], "bad_response", "{line}");
            assert_eq!(o.fingerprint, None, "{line}");
        }
    }

    /// A record line as `read_chain` passes it, with the fields that `status` reads.
    fn record_line(seq: u64, kind: &str, action: &str, target: Value, outputs: Value) -> Value {
        let state = if kind == "refusal" {
            Value::Null
        } else {
            outputs
                .get("state")
                .cloned()
                .unwrap_or(Value::from("clean"))
        };
        serde_json::json!({
            "seq": seq,
            "time": format!("2026-12-18T00:00:{seq:02}Z"),
            "kind": kind,
            "component": "gateway",
            "target": target,
            "action": action,
            "outputs": outputs,
            "state": state,
        })
    }

    fn checked(seq: u64, target: &str, check: &str, state: &str, reason: Value) -> Value {
        let mut line = record_line(
            seq,
            "check",
            "check",
            Value::from(target),
            serde_json::json!({"check": check, "reason": reason, "results": []}),
        );
        line["state"] = Value::from(state);
        line
    }

    #[test]
    fn status_keeps_the_latest_line_of_each_pair_in_sorted_order() {
        let lines = [
            checked(1, "web-1", "open-port", "finding", Value::Null),
            checked(2, "db-1", "open-port", "clean", Value::Null),
            checked(
                3,
                "web-1",
                "account-lock",
                "check_failed",
                Value::from("read_failed"),
            ),
            // Lines that do not count.
            record_line(
                4,
                "check",
                "scope_check",
                Value::from("web-1"),
                serde_json::json!({"host_key": "x"}),
            ),
            record_line(
                5,
                "check",
                "check",
                Value::from("web-1"),
                serde_json::json!({"reason": "unreachable", "detail": "x"}),
            ),
            record_line(
                6,
                "check",
                "check",
                Value::Null,
                serde_json::json!({"targets": 0}),
            ),
            record_line(
                7,
                "refusal",
                "check",
                Value::from("web-1"),
                serde_json::json!({"reason": "host_key_mismatch"}),
            ),
            record_line(
                8,
                "check",
                "check",
                Value::from(1),
                serde_json::json!({"check": "open-port"}),
            ),
            {
                let mut l = checked(9, "web-1", "open-port", "clean", Value::Null);
                l["component"] = Value::from("helper");
                l
            },
            // The later run changes the state, and a reason that is not a string counts as null.
            checked(10, "web-1", "open-port", "clean", Value::from(5)),
        ];
        let mut latest = Latest::default();
        for line in &lines {
            latest.add(line);
        }
        let o = latest.outcome(FP.to_string());
        assert_eq!(
            o.lines,
            [
                "db-1 open-port clean",
                "web-1 account-lock check_failed read_failed",
                "web-1 open-port clean",
            ]
        );
        assert_eq!(o.code, 1);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
        assert_eq!(
            json["checks"][2],
            serde_json::json!({"target": "web-1", "check": "open-port", "state": "clean", "reason": null, "seq": 10, "time": "2026-12-18T00:00:10Z"})
        );
        assert_eq!(json["checks"][1]["reason"], "read_failed");
    }

    #[test]
    fn status_exit_code() {
        for (state, code) in [
            ("clean", 0),
            ("finding", 1),
            ("check_failed", 1),
            ("not_checked", 1),
        ] {
            let mut latest = Latest::default();
            latest.add(&checked(1, "web-1", "a", "clean", Value::Null));
            latest.add(&checked(2, "web-2", "a", state, Value::Null));
            assert_eq!(latest.outcome(FP.to_string()).code, code, "{state}");
        }
        let o = Latest::default().outcome(FP.to_string());
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.json["checks"], serde_json::json!([]));
    }
}
