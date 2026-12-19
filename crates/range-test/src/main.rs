//! `seawall-range-test`: the Rust range test of check_library.md, "Testing", "On the range".
//!
//! It runs its cases against the machines of one run of `range/up.sh`, over SSH, with the
//! keys and the pinned host keys of the run folder. CL0 task 10 gives it one case,
//! `refused-forced`: every refused case of the helper's tests, sent through the forced commands
//! of `seawall-read` and `seawall-write` on each machine, must be refused. The README gives the
//! usage, the exit codes and the last lines.
//!
//! The argument parsing, the sendable filter, the expected outcome and the scope loader are
//! portable and have unit tests on every host. The SSH part is Linux only, as the range is.

// Off Linux, `main` stops before the portable parts, so the compiler sees them as unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};

use russh::keys::PublicKey;
use serde::Deserialize;

/// The refused cases of `crates/helper/tests/refused_input.rs` and `binary.rs`, from the same
/// file, so the three runs cannot drift apart. The module may use only `protocol` and the
/// standard library, the dependencies that this crate shares with the helper's tests.
#[path = "../../helper/tests/common/mod.rs"]
mod cases;

/// The cases of the program, in the order that a run without `--case` runs them.
const CASES: [&str; 1] = ["refused-forced"];

/// The usage line of a usage error.
const USAGE: &str = "usage: seawall-range-test --run <run folder> [--case <name>]";

/// The files of the run folder that a run needs.
const RUN_FILES: [&str; 3] = ["scope.toml", "read_key", "write_key"];

/// The arguments of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    run: PathBuf,
    /// The cases to run, in order.
    cases: Vec<&'static str>,
}

/// Parses the arguments after the program name. An error is the one line of a usage error.
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut run = None;
    let mut case = None;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let slot = match flag.as_str() {
            "--run" => &mut run,
            "--case" => &mut case,
            _ => return Err(format!("unknown argument {flag:?}")),
        };
        if slot.is_some() {
            return Err(format!("{flag} is given twice"));
        }
        let Some(value) = rest.next() else {
            return Err(format!("{flag} needs a value"));
        };
        *slot = Some(value.clone());
    }
    let Some(run) = run else {
        return Err("--run is missing".to_string());
    };
    let cases = match case {
        None => CASES.to_vec(),
        Some(name) => match CASES.iter().find(|c| **c == name) {
            Some(c) => vec![*c],
            None => return Err(format!("unknown case {name:?}")),
        },
    };
    Ok(Args {
        run: PathBuf::from(run),
        cases,
    })
}

/// Checks that the run folder holds a readable file of each name of `RUN_FILES`.
fn check_run_folder(run: &Path) -> Result<(), String> {
    for name in RUN_FILES {
        let path = run.join(name);
        std::fs::File::open(&path)
            .map_err(|e| format!("{} has no readable {name}: {e}", run.display()))?;
        if !std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            return Err(format!(
                "{} has no readable {name}: not a file",
                run.display()
            ));
        }
    }
    Ok(())
}

/// The words of a case as the forced command passes them on, or `None` when it cannot. The
/// forced command `set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND`
/// splits the command on blanks, so a case with no words, an empty word or a word that holds
/// whitespace would reach the helper as other words. `set -f` keeps glob characters as they are.
fn sendable(words: &[String]) -> Option<String> {
    if words.is_empty()
        || words
            .iter()
            .any(|w| w.is_empty() || w.chars().any(char::is_whitespace))
    {
        return None;
    }
    Some(words.join(" "))
}

/// The two accounts of a target, each with its forced command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Account {
    Read,
    Write,
}

impl Account {
    const ALL: [Account; 2] = [Account::Read, Account::Write];

    fn user(self) -> &'static str {
        match self {
            Account::Read => "seawall-read",
            Account::Write => "seawall-write",
        }
    }

    /// The key file of the account in the run folder.
    fn key_file(self) -> &'static str {
        match self {
            Account::Read => "read_key",
            Account::Write => "write_key",
        }
    }
}

/// Who refuses a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refuser {
    /// The account's sudoers rule covers the words, so the helper runs and refuses them.
    Helper,
    /// The rule does not cover the words, so `sudo -n` refuses them.
    Sudo,
}

/// Who refuses the words for the account, from the rules of `helper/sudoers.d/seawall`:
/// `seawall-read` may run `inspect` with any words, and `seawall-write` may run `apply`,
/// `confirm` and `reverse` with any words, and `inspect helper_checksum` exactly.
fn expected(account: Account, words: &[String]) -> Refuser {
    let mode = words.first().map(String::as_str).unwrap_or("");
    let covered = match account {
        Account::Read => mode == "inspect",
        Account::Write => {
            matches!(mode, "apply" | "confirm" | "reverse")
                || words == ["inspect", "helper_checksum"]
        }
    };
    if covered {
        Refuser::Helper
    } else {
        Refuser::Sudo
    }
}

/// Checks the result of one refused call. `Helper` passes on exit 64, no standard output and a
/// standard error of exactly `seawall-helper: <reason>` and a newline. `Sudo` passes on exit 1,
/// no standard output and a standard error that starts with `sudo: `. An error says what
/// differed.
fn check_refusal(
    refuser: Refuser,
    reason: &str,
    exit: Option<u32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), String> {
    let Some(exit) = exit else {
        return Err("no exit status".to_string());
    };
    let (want_exit, stderr_ok) = match refuser {
        Refuser::Helper => (
            64,
            stderr == format!("seawall-helper: {reason}\n").as_bytes(),
        ),
        Refuser::Sudo => (1, stderr.starts_with(b"sudo: ")),
    };
    if exit != want_exit || !stdout.is_empty() || !stderr_ok {
        return Err(format!(
            "want the {refuser:?} refusal (exit {want_exit}), got exit {exit}, stdout {:?}, stderr {:?}",
            String::from_utf8_lossy(&stdout[..stdout.len().min(300)]),
            String::from_utf8_lossy(&stderr[..stderr.len().min(300)]),
        ));
    }
    Ok(())
}

/// One machine of the run.
#[derive(Debug, Clone)]
struct Target {
    name: String,
    host: String,
    port: u16,
    host_key: PublicKey,
}

#[derive(Deserialize)]
struct ScopeFile {
    #[serde(default)]
    target: Vec<TargetEntry>,
}

/// The keys of a `[[target]]` that the case reads. Any other key is ignored, so a later key of
/// the scope file does not break the case.
#[derive(Deserialize)]
struct TargetEntry {
    name: String,
    host: String,
    port: u16,
    host_key: String,
}

/// The targets of the run's `scope.toml`, in file order. A file with no target, or a target with
/// an empty or invalid `host_key`, is an error.
fn load_scope(text: &str) -> Result<Vec<Target>, String> {
    let file: ScopeFile =
        toml::from_str(text).map_err(|e| format!("scope.toml does not parse: {e}"))?;
    if file.target.is_empty() {
        return Err("scope.toml has no target".to_string());
    }
    file.target
        .into_iter()
        .map(|t| {
            if t.host_key.trim().is_empty() {
                return Err(format!("the target {} has an empty host_key", t.name));
            }
            let host_key = PublicKey::from_openssh(t.host_key.trim())
                .map_err(|e| format!("the host_key of the target {} is not valid: {e}", t.name))?;
            Ok(Target {
                name: t.name,
                host: t.host,
                port: t.port,
                host_key,
            })
        })
        .collect()
}

/// A refused case that the forced command can carry: the command to send, the words and the
/// helper's reason.
struct Sent {
    command: String,
    words: Vec<String>,
    reason: String,
}

/// The refused cases split into those that are sent and the number of those that are not.
fn sent_cases() -> (Vec<Sent>, usize) {
    let mut sent = Vec::new();
    let mut not_sent = 0;
    for case in cases::refused() {
        match sendable(&case.words) {
            Some(command) => sent.push(Sent {
                command,
                words: case.words,
                reason: case.reason,
            }),
            None => not_sent += 1,
        }
    }
    (sent, not_sent)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("seawall-range-test: Linux only");
    std::process::exit(64);
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args).and_then(|a| check_run_folder(&a.run).map(|()| a)) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("seawall-range-test: {e}");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("seawall-range-test: cannot start the runtime: {e}");
            println!("range-test: FAIL setup");
            std::process::exit(1);
        }
    };
    for case in &args.cases {
        let result = match *case {
            "refused-forced" => runtime.block_on(linux::refused_forced(&args.run)),
            other => Err(format!("no code for the case {other}")),
        };
        if let Err(e) = result {
            println!("FAIL {case}: {e}");
            println!("range-test: FAIL {case}");
            std::process::exit(1);
        }
        println!("ok {case}");
    }
    println!("range-test: PASS");
}

/// The SSH client and the cases that use it. It follows `connect` and `run_command` of
/// `crates/gateway/src/read.rs` without linking the gateway, which later cases test.
#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use russh::client::{self, Handle};
    use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
    use russh::{ChannelMsg, Disconnect};

    use super::{Account, Target, check_refusal, expected, load_scope, sent_cases};

    /// How long the TCP connect, the SSH handshake and the sign-in may take.
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long one call may take, as `target_ssh` of `range/test-m2.sh`.
    const CALL_TIMEOUT: Duration = Duration::from_secs(120);
    /// The most bytes of standard output, and of standard error, that a call keeps.
    const MAX_OUTPUT: usize = 64 * 1024;

    /// Accepts only the pinned host key, and keeps the fingerprint of any other key offered.
    struct Pin {
        host_key: russh::keys::PublicKey,
        offered: Arc<Mutex<Option<String>>>,
    }

    impl client::Handler for Pin {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            let fingerprint = match key {
                PublicKeyOrCertificate::PublicKey { key, .. } => {
                    if key.key_data() == self.host_key.key_data() {
                        return Ok(true);
                    }
                    key.fingerprint(HashAlg::Sha256).to_string()
                }
                // The client sends no certificate types, so this arm fails closed.
                PublicKeyOrCertificate::Certificate(cert) => {
                    cert.public_key().fingerprint(HashAlg::Sha256).to_string()
                }
            };
            *self.offered.lock().unwrap_or_else(PoisonError::into_inner) = Some(fingerprint);
            Ok(false)
        }
    }

    /// A signed-in session to one machine as one account.
    struct Session {
        handle: Handle<Pin>,
        what: String,
    }

    /// The exit status and the output of one call.
    struct Output {
        exit: Option<u32>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    impl Session {
        async fn connect(
            target: &Target,
            account: Account,
            key: Arc<PrivateKey>,
        ) -> Result<Session, String> {
            let what = format!("{} as {}", target.name, account.user());
            let offered = Arc::new(Mutex::new(None));
            let handler = Pin {
                host_key: target.host_key.clone(),
                offered: Arc::clone(&offered),
            };
            let config = Arc::new(client::Config {
                inactivity_timeout: Some(CALL_TIMEOUT),
                ..Default::default()
            });
            let sign_in = async {
                let mut handle =
                    client::connect(config, (target.host.as_str(), target.port), handler)
                        .await
                        .map_err(|e| format!("connecting: {e}"))?;
                let auth = handle
                    .authenticate_publickey(account.user(), PrivateKeyWithHashAlg::new(key, None))
                    .await
                    .map_err(|e| format!("signing in: {e}"))?;
                if !auth.success() {
                    return Err("the machine refused the sign-in".to_string());
                }
                Ok(handle)
            };
            let result = tokio::time::timeout(CONNECT_TIMEOUT, sign_in).await;
            if let Some(offered) = offered
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return Err(format!(
                    "{what}: the machine offered the host key {offered}, not the host_key of scope.toml"
                ));
            }
            match result {
                Ok(Ok(handle)) => Ok(Session { handle, what }),
                Ok(Err(e)) => Err(format!("{what}: {e}")),
                Err(_) => Err(format!(
                    "{what}: no session within {} seconds",
                    CONNECT_TIMEOUT.as_secs()
                )),
            }
        }

        /// Runs one command on its own channel and reads it until the channel closes.
        async fn call(&mut self, command: &str) -> Result<Output, String> {
            let call = async {
                let mut channel = self
                    .handle
                    .channel_open_session()
                    .await
                    .map_err(|e| format!("opening a channel: {e}"))?;
                channel
                    .exec(true, command)
                    .await
                    .map_err(|e| format!("starting the command: {e}"))?;
                let mut out = Output {
                    exit: None,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                };
                while let Some(msg) = channel.wait().await {
                    let (buf, data) = match msg {
                        ChannelMsg::Data { ref data } => (&mut out.stdout, data),
                        ChannelMsg::ExtendedData { ref data, ext: 1 } => (&mut out.stderr, data),
                        ChannelMsg::ExitStatus { exit_status } => {
                            out.exit = Some(exit_status);
                            continue;
                        }
                        _ => continue,
                    };
                    if buf.len() + data.len() > MAX_OUTPUT {
                        return Err(format!("the output is over {MAX_OUTPUT} bytes"));
                    }
                    buf.extend_from_slice(data);
                }
                Ok(out)
            };
            match tokio::time::timeout(CALL_TIMEOUT, call).await {
                Ok(Ok(out)) => Ok(out),
                Ok(Err(e)) => Err(format!("{}: {command:?}: {e}", self.what)),
                Err(_) => Err(format!(
                    "{}: {command:?}: no result within {} seconds",
                    self.what,
                    CALL_TIMEOUT.as_secs()
                )),
            }
        }

        async fn disconnect(self) {
            let _ = self
                .handle
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
        }
    }

    fn load_key(run: &Path, account: Account) -> Result<Arc<PrivateKey>, String> {
        let path = run.join(account.key_file());
        russh::keys::load_secret_key(&path, None)
            .map(Arc::new)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// `inspect pending` as `seawall-read` on one machine: the standard output of a call that
    /// exits 0.
    async fn pending(target: &Target, key: Arc<PrivateKey>) -> Result<Vec<u8>, String> {
        let mut session = Session::connect(target, Account::Read, key).await?;
        let result = session.call("inspect pending").await;
        let what = session.what.clone();
        session.disconnect().await;
        let out = result?;
        if out.exit != Some(0) {
            return Err(format!(
                "{what}: inspect pending exited {:?}: {}",
                out.exit,
                String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(300)])
            ));
        }
        Ok(out.stdout)
    }

    /// The case `refused-forced`: each sendable refused case, through the forced command of
    /// each account on each machine, is refused by the helper or by sudo as `expected` says,
    /// and `inspect pending` reads the same on each machine before and after.
    pub async fn refused_forced(run: &Path) -> Result<(), String> {
        let path = run.join("scope.toml");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let targets = load_scope(&text)?;
        let read_key = load_key(run, Account::Read)?;
        let write_key = load_key(run, Account::Write)?;
        let (sent, not_sent) = sent_cases();
        println!(
            "range-test: refused-forced sends {} cases as each account to each of {} machines; {not_sent} cases cannot pass the forced command and are not sent",
            sent.len(),
            targets.len()
        );
        if sent.is_empty() {
            return Err("no case was sent".to_string());
        }
        let mut before = Vec::new();
        for target in &targets {
            before.push(pending(target, Arc::clone(&read_key)).await?);
        }
        for target in &targets {
            for account in Account::ALL {
                let key = match account {
                    Account::Read => Arc::clone(&read_key),
                    Account::Write => Arc::clone(&write_key),
                };
                let mut session = Session::connect(target, account, key).await?;
                let mut result = Ok(());
                for case in &sent {
                    let refuser = expected(account, &case.words);
                    result = match session.call(&case.command).await {
                        Ok(out) => {
                            check_refusal(refuser, &case.reason, out.exit, &out.stdout, &out.stderr)
                                .map_err(|e| format!("{}: {:?}: {e}", session.what, case.command))
                        }
                        Err(e) => Err(e),
                    };
                    if result.is_err() {
                        break;
                    }
                }
                session.disconnect().await;
                result?;
            }
        }
        for (target, before) in targets.iter().zip(&before) {
            let after = pending(target, Arc::clone(&read_key)).await?;
            if &after != before {
                return Err(format!(
                    "{}: inspect pending was {:?} before the cases and is {:?} after",
                    target.name,
                    String::from_utf8_lossy(before),
                    String::from_utf8_lossy(&after)
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S";

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn the_case_list_is_whole() {
        assert_eq!(cases::refused().len(), cases::REFUSED_COUNT);
    }

    #[test]
    fn arguments() {
        let ok = parse_args(&strings(&["--run", "/r"])).unwrap();
        assert_eq!(ok.run, PathBuf::from("/r"));
        assert_eq!(ok.cases, vec!["refused-forced"]);
        let ok = parse_args(&strings(&["--case", "refused-forced", "--run", "/r"])).unwrap();
        assert_eq!(ok.cases, vec!["refused-forced"]);
        for bad in [
            &[][..],
            &["--case", "refused-forced"][..],
            &["--run"][..],
            &["--run", "/r", "--run", "/s"][..],
            &["--run", "/r", "--case", "other"][..],
            &[
                "--run",
                "/r",
                "--case",
                "refused-forced",
                "--case",
                "refused-forced",
            ][..],
            &["--run", "/r", "--verbose"][..],
            &["/r"][..],
        ] {
            assert!(parse_args(&strings(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_run_folder_needs_its_three_files() {
        let dir = std::env::temp_dir().join(format!("range-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in RUN_FILES {
            std::fs::remove_file(dir.join(name)).ok();
        }
        assert!(check_run_folder(&dir).is_err());
        for name in RUN_FILES {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        assert!(check_run_folder(&dir).is_ok());
        std::fs::remove_file(dir.join("write_key")).unwrap();
        assert!(check_run_folder(&dir).is_err());
        std::fs::create_dir(dir.join("write_key")).unwrap();
        assert!(check_run_folder(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_the_forced_command_can_carry() {
        assert_eq!(
            sendable(&strings(&["inspect", "pending*"])).as_deref(),
            Some("inspect pending*")
        );
        assert_eq!(sendable(&strings(&["$(id)"])).as_deref(), Some("$(id)"));
        for bad in [
            &[][..],
            &[""][..],
            &["apply", ""][..],
            &["apply", " 22"][..],
            &["apply", "a\tb"][..],
            &["apply", "a\nid"][..],
        ] {
            assert_eq!(sendable(&strings(bad)), None, "{bad:?}");
        }
        let (sent, not_sent) = sent_cases();
        assert!(!sent.is_empty());
        assert!(not_sent > 0);
        assert_eq!(sent.len() + not_sent, cases::REFUSED_COUNT);
    }

    #[test]
    fn who_refuses() {
        use Account::{Read, Write};
        use Refuser::{Helper, Sudo};
        for (account, words, want) in [
            (Read, &["inspect", "unknown"][..], Helper),
            (Read, &["inspect"][..], Helper),
            (Read, &["inspect", "helper_checksum", "x"][..], Helper),
            (Read, &["apply", "x"][..], Sudo),
            (Read, &["confirm", "p1"][..], Sudo),
            (Read, &["reverse", "p1"][..], Sudo),
            (Read, &["unknown"][..], Sudo),
            (Read, &["Inspect", "pending"][..], Sudo),
            (Write, &["apply"][..], Helper),
            (Write, &["apply", "x"][..], Helper),
            (Write, &["confirm", "p1", "x"][..], Helper),
            (Write, &["reverse", "x"][..], Helper),
            (Write, &["inspect", "helper_checksum"][..], Helper),
            (Write, &["inspect", "helper_checksum", "x"][..], Sudo),
            (Write, &["inspect", "pending"][..], Sudo),
            (Write, &["inspect"][..], Sudo),
            (Write, &["unknown"][..], Sudo),
            (Write, &["APPLY", "p1"][..], Sudo),
        ] {
            assert_eq!(
                expected(account, &strings(words)),
                want,
                "{account:?} {words:?}"
            );
        }
    }

    #[test]
    fn the_refusal_checks() {
        let r = "unknown mode";
        let helper_err = b"seawall-helper: unknown mode\n";
        assert!(check_refusal(Refuser::Helper, r, Some(64), b"", helper_err).is_ok());
        assert!(check_refusal(Refuser::Helper, r, Some(1), b"", helper_err).is_err());
        assert!(check_refusal(Refuser::Helper, r, None, b"", helper_err).is_err());
        assert!(check_refusal(Refuser::Helper, r, Some(64), b"x", helper_err).is_err());
        assert!(check_refusal(Refuser::Helper, "no mode", Some(64), b"", helper_err).is_err());
        assert!(
            check_refusal(
                Refuser::Helper,
                r,
                Some(64),
                b"",
                b"seawall-helper: unknown mode"
            )
            .is_err()
        );
        let sudo_err = b"sudo: a password is required\n";
        assert!(check_refusal(Refuser::Sudo, r, Some(1), b"", sudo_err).is_ok());
        assert!(check_refusal(Refuser::Sudo, r, Some(64), b"", helper_err).is_err());
        assert!(check_refusal(Refuser::Sudo, r, Some(1), b"", b"other\n").is_err());
        assert!(check_refusal(Refuser::Sudo, r, Some(1), b"x", sudo_err).is_err());
        assert!(check_refusal(Refuser::Sudo, r, None, b"", sudo_err).is_err());
    }

    #[test]
    fn the_scope_file() {
        let text = format!(
            "[[target]]\nname = \"a\"\nhost = \"127.0.0.1\"\nport = 2201\nhost_key = \"{KEY_A}\"\nprofile = \"later\"\n\n[[target]]\nname = \"b\"\nhost = \"127.0.0.1\"\nport = 2202\nhost_key = \"{KEY_A} b\"\n"
        );
        let targets = load_scope(&text).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].name, "a");
        assert_eq!(targets[1].port, 2202);
        assert_eq!(targets[0].host, "127.0.0.1");
        assert_eq!(
            targets[0].host_key.key_data(),
            targets[1].host_key.key_data()
        );
        assert!(load_scope("").is_err());
        assert!(load_scope("# no target\n").is_err());
        assert!(
            load_scope("[[target]]\nname = \"a\"\nhost = \"h\"\nport = 22\nhost_key = \"\"\n")
                .is_err()
        );
        assert!(
            load_scope("[[target]]\nname = \"a\"\nhost = \"h\"\nport = 22\nhost_key = \"ssh-ed25519 AAAA\"\n")
                .is_err()
        );
        assert!(load_scope("[[target]]\nname = \"a\"\nhost = \"h\"\nport = 22\n").is_err());
    }
}
