//! `seawall-range-test`: the range test of check_library.md, "Testing", "On the range".
//!
//! It runs every range case against the machines of one run of `range/up.sh`. It builds the
//! gateway, the executor and the command line of the tree, and one gateway from a changed
//! copy of the tree, and runs the checks and the fixes through them ([`inspect`], [`fixes`],
//! [`expected`], [`tools`]). It talks to the machines over SSH, with the keys and the pinned host
//! keys of the run folder. The fix cases and `refused-forced` read each fact and `pending` as
//! `seawall-read` over SSH, and `guard-reverse`, the firewall cases,
//! `state-kinds` and `by-hand` apply their steps as `seawall-write`. Only `helper-checksum`, `signed-plans`,
//! `hardware-keys-only`, `default-expected`, `fix-closes`, the firewall cases, `state-kinds`,
//! `by-hand`, `decline`, `check-service`, `validation`, `setup`, `feed-service` and the three cases of [`way_in`] use the admin channel,
//! the QEMU guest agent of [`agent`].
//! `helper-checksum` changes the helper of a clean machine through it and puts the first file back. The next
//! four and `state-kinds` read machine state through it,
//! and `hardware-keys-only` also changes the approvers file through it. `firewall-persist` restarts its machines through it, and `firewall-reads` changes an
//! nftables table while the helper reads the rules. After a failure, both also read the state of their
//! machine through it, and then the state of the processors from QEMU ([`qmp`]) and the last console
//! lines ([`console`]). The three cases of [`fixes::Reloads`] run their script through the admin channel. `by-hand` runs the
//! commands that `seawall fix manual` prints through it, and restarts and reads its machines as
//! `firewall-persist` does. `decline` runs them through it too. After a failed case, the program also reads the state of the apt jobs of the
//! default machines through that channel. The cases, in the order of [`CASES`]:
//!
//! *   `build`, then the check cases `full-check`, `clean-target`, `host-key`, `helper-checksum` and
//!     `helper-fails` ([`inspect`]).
//! *   `default-expected` on the default machines ([`expected`]).
//! *   The fix cases `fix-closes`, `reverse`, `decline`, `health-fails`,
//!     `guard-reverse`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`,
//!     `firewall-reload-busy`, `firewall-load-tables`, `state-kinds` and `by-hand` ([`fixes`]).
//! *   `way-in`, `way-in-cut` and `way-in-old`: the sockets of the way in, a connection that breaks,
//!     and the way in of an earlier version ([`way_in`]).
//! *   `check-service`: the values, the refusals and the rights of the services that read the facts
//!     ([`check_service`]).
//! *   `refused-forced`: the refused cases of the helper's tests, sent through the forced
//!     commands of `seawall-read` and `seawall-write`, must be refused: every case on each planted
//!     machine, and one on each other machine. With `SEAWALL_CHECK_ALL=true`, every machine gets
//!     every case.
//! *   `signed-plans`: on the planted machine, a plan of `account_lock guest` signed with the
//!     range's approver key applies and reverses, and an unsigned plan, a plan with changed words,
//!     an expired plan, a plan signed by a key that is not enrolled, a plan for another target's
//!     host key and the signed plan sent again are each refused with their reason, with
//!     `/etc/shadow` unchanged. `apply cancel` uses up a second signed plan with no change, and the
//!     `apply` of that plan is refused too. With `--out <folder>`, it writes one line per helper
//!     call to `<folder>/signed-plans.jsonl`, which `seawall-record-trace --signed-plans` converts
//!     into a trace of `specs/SignedPlans.tla`.
//! *   `hardware-keys-only`: on the same machine, with the line `hardware-keys-only` in its
//!     approvers file, a plan signed by the range's file key is refused, and a plan signed by an
//!     emulated hardware key applies and reverses. The case puts the first file back.
//! *   `copy-shelf`: `seawall-copy-fetch` puts the packages of the default machines on a shelf, from the
//!     real archives ([`shelf`]). Only `--case copy-shelf` runs it.
//! *   `setup`: on the planted machines, `seawall-setup` and the commands that it prints leave the same
//!     server for each choice of the parts, and their UNDO takes it back ([`setup`]). The case saves
//!     the install first and puts it back.
//! *   `feed-service`: on the clean machines, the packaged units of the daily download of security data run
//!     with every limit of their files, and the gateway reads what they write ([`feed_service`]). The case
//!     removes what it made.
//! *   `verify-chain`: the export of both records of the run and `scripts/verify_chain.py` on
//!     each.
//!
//! The cases run one after the other. Only in a run with `--cases`, the two of [`BESIDE`] run at the same time.
//!
//! `--cases` runs the cases of a list and prints one line for each case that it leaves out. So the integration check
//! divides the cases over several runners, and leaves out those that a change cannot affect.
//! `--build <folder>` only makes the programs of the case `build`, with `--cases` only those that these cases use
//! ([`Programs`]). A run with `--built <folder>` takes them from there. So the integration check builds while
//! its machines start.
//!
//! Only `--case validation` starts the case `validation`: two questions from the network before and
//! after two fixes ([`validation`], [`question`]). It writes files, restarts its planted machines and
//! puts them back through the admin channel.
//!
//! With `--suite domain` it runs the domain suite instead, on the containers of `range/domain/`
//! ([`domain`]), and with `--lookup-request` it sends one request to the lookup service. With
//! `--suite copies` it runs the copies suite, on a network of its own ([`copies`]).
//!
//! The README gives the usage, the exit codes and the last lines.
//!
//! The argument parsing, the case order, the sendable filter, the expected outcome, the scope
//! loader, the signed plans, the call lines, the object checks and the assertions of each case
//! are portable and have unit tests on every host. So is the SSH connection of `connect`, which a
//! build off Linux holds only for its tests. The SSH sessions, the agent part and the cases are Linux
//! only, as the range is.

// Off Linux, `main` stops before the portable parts, so the compiler sees them as unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};

use protocol::parse::approvers::HARDWARE_KEYS_ONLY;
use protocol::plan_block::{Finding, PlanBlock};
use protocol::sshsig::NAMESPACE;
use protocol::steps::StepType;
use rand::Rng;
use russh::kex;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::public::{KeyData, SkEd25519};
use russh::keys::ssh_key::sha2::{Digest, Sha256};
use russh::keys::ssh_key::{self, LineEnding, Signature, SigningKey, SshSig};
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use serde::Deserialize;

mod agent;
mod check_service;
#[cfg(any(target_os = "linux", test))]
mod connect;
mod console;
mod copies;
mod domain;
mod expected;
mod feed_service;
mod fixes;
mod inspect;
#[cfg(unix)]
mod qmp;
mod question;
mod setup;
mod shelf;
mod tools;
mod validation;
mod way_in;

use tools::{Distribution, Role};
use xtask::programs::{GATEWAY_CASES, Programs};

/// The refused cases of `crates/helper/tests/refused_input.rs` and `binary.rs`, from the same
/// file, so the three runs cannot drift apart. The module may use only `protocol` and the
/// standard library, the dependencies that this crate shares with the helper's tests.
#[path = "../../helper/tests/common/mod.rs"]
mod cases;

/// The cases of the program, in the order that a run without `--case` runs them.
const CASES: [&str; 30] = [
    "build",
    "full-check",
    "clean-target",
    "host-key",
    "helper-checksum",
    "helper-fails",
    "default-expected",
    "fix-closes",
    "reverse",
    "decline",
    "health-fails",
    "guard-reverse",
    "firewall-persist",
    "firewall-reads",
    "firewall-reload-idle",
    "firewall-reload-busy",
    "firewall-load-tables",
    "state-kinds",
    "by-hand",
    "way-in",
    "way-in-cut",
    "way-in-old",
    "check-service",
    "refused-forced",
    "signed-plans",
    "hardware-keys-only",
    "copy-shelf",
    "setup",
    "feed-service",
    "verify-chain",
];

/// The cases that are not in [`CASES`], so that only `--case` starts them. `validation` takes long, and
/// a planted machine is a little different after its restart.
const BY_NAME_ONLY: [&str; 1] = ["validation"];

/// The cases that `--case <case>` runs before the case itself, in order.
fn needs(case: &str) -> &'static [&'static str] {
    match case {
        "reverse" => &["build", "fix-closes"],
        "copy-shelf" | "setup" | "feed-service" => &["build"],
        c if GATEWAY_CASES.contains(&c) => &["build"],
        _ => &[],
    }
}

/// The cases that `--case <case>` runs after the case itself: `reverse` after `fix-closes`, so that
/// a run that passes leaves no fix applied. A run stops at the first failed case, so a failure in
/// `fix-closes` can leave one applied.
fn follows(case: &str) -> &'static [&'static str] {
    match case {
        "fix-closes" => &["reverse"],
        _ => &[],
    }
}

/// The cases of the list of `--cases`, in the order of [`CASES`]. The list must hold every
/// case that one of its cases needs or that must follow it. `verify-chain` checks the records of the cases with a
/// gateway, and the step `conform` after it reads the calls of `signed-plans`.
fn chosen(list: &str) -> Result<Vec<&'static str>, String> {
    let names: Vec<&str> = list.split(',').collect();
    for (i, name) in names.iter().enumerate() {
        if *name == "copy-shelf" {
            return Err("--cases takes no copy-shelf: only --case copy-shelf runs it".to_string());
        }
        if !CASES.contains(name) {
            return Err(format!(
                "--cases has {name:?}, which is no case of this run"
            ));
        }
        if names[..i].contains(name) {
            return Err(format!("--cases has {name} twice"));
        }
        let records = GATEWAY_CASES.iter().chain(&["signed-plans"]);
        let records = records.filter(|c| *name == "verify-chain" && !BY_NAME_ONLY.contains(c));
        let mut with = needs(name).iter().chain(follows(name)).chain(records);
        if let Some(missing) = with.find(|c| !names.contains(c)) {
            return Err(format!("--cases has {name} without {missing}"));
        }
    }
    Ok(CASES.into_iter().filter(|c| names.contains(c)).collect())
}

/// Why the run leaves the case out, or `None` when it runs it. `copy-shelf` depends on the speed of
/// public archives, so only `--case copy-shelf` runs it, and `.github/workflows/copies.yml` has a job for it.
fn left_out(case: &str, named: Option<&str>) -> Option<String> {
    (case == "copy-shelf" && named != Some(case))
        .then(|| "a run of every case leaves it out. To run it, add --case copy-shelf".to_string())
}

/// Two cases that run at the same time in a run with `--cases` that has both. `setup` uses only the planted
/// machines and `feed-service` only the clean ones, both through the admin channel of each machine. Neither
/// one sends a request to the gateway of the range host, writes to a record or opens a port there.
const BESIDE: [&str; 2] = ["setup", "feed-service"];

/// The steps of a run: each case alone, in order. With `divided`, the two of [`BESIDE`] are one step. Only a run
/// with `--cases` is divided: the integration check gives a list to the legs of a pull request and of the merge
/// queue. The daily run and the run before a release have no list, so their cases run one at a time.
fn steps(cases: &[&'static str], divided: bool) -> Vec<Vec<&'static str>> {
    let mut steps: Vec<Vec<&'static str>> = Vec::new();
    for &case in cases {
        match steps.last_mut() {
            Some(last) if divided && *last == BESIDE[..1] && case == BESIDE[1] => last.push(case),
            _ => steps.push(vec![case]),
        }
    }
    steps
}

/// The lines for the cases of a step, each with its own name, and the first case that failed with its error.
/// The caller prints the `FAIL` line of that one, and the lines have those of any other failure.
fn verdicts(
    step: &[&'static str],
    results: Vec<Result<tools::Outcome, String>>,
) -> (Vec<String>, Option<(&'static str, String)>) {
    let mut lines = Vec::new();
    let mut failed = None;
    let count = results.len();
    for (&case, result) in step.iter().zip(results) {
        match result {
            Ok(tools::Outcome::Done) => lines.push(format!("ok {case}")),
            Ok(tools::Outcome::Skip(why)) => lines.push(format!("skip {case}: {why}")),
            Err(e) if failed.is_none() => failed = Some((case, e)),
            Err(e) => lines.push(format!("FAIL {case}: {e}")),
        }
    }
    // A case with no result must not pass.
    if count != step.len() && failed.is_none() {
        failed = Some((step[0], format!("{count} results for the cases {step:?}")));
    }
    (lines, failed)
}

/// The usage line of a usage error.
const USAGE: &str = "usage: seawall-range-test --run <run folder> [--distribution <debian-13|ubuntu-24.04|debian-12|ubuntu-22.04>[,...]] [--case <name> | --cases <name>[,...]] [--built <folder>] [--out <folder>] [--export <folder>] [--bless-expected]
       seawall-range-test --build <folder> [--cases <name>[,...]]";

/// The file of the case `signed-plans` in the `--out` folder: one line per helper call.
const CALLS_FILE: &str = "signed-plans.jsonl";

/// The files of the run folder that a run needs. The case `signed-plans` also needs the socket of
/// the admin channel, `<machine>.qga`, which it checks itself.
const RUN_FILES: [&str; 5] = [
    "scope.toml",
    "read_key",
    "write_key",
    "approver_ed25519",
    "approvers",
];

/// The arguments of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    run: PathBuf,
    /// The cases to run, in order.
    cases: Vec<&'static str>,
    /// The cases that `--cases` leaves out.
    left: Vec<&'static str>,
    /// Whether `--cases` is given, see [`steps`].
    divided: bool,
    /// The case of `--case`, when given.
    named: Option<&'static str>,
    /// The folder of the call lines of `signed-plans`, when given.
    out: Option<PathBuf>,
    /// The folder that `verify-chain` copies the checked export of the fix record to, when given.
    export: Option<PathBuf>,
    /// The distributions of `--distribution`, when given.
    distributions: Option<Vec<Distribution>>,
    /// The folder of an earlier `--build`, whose programs the case `build` takes, when given.
    built: Option<PathBuf>,
    /// `--bless-expected`: write the expected files instead of running the cases.
    bless: bool,
}

/// Parses the arguments after the program name. An error is the one line of a usage error.
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut run = None;
    let mut case = None;
    let mut list = None;
    let mut out = None;
    let mut export = None;
    let mut distribution = None;
    let mut built = None;
    let mut bless = false;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let slot = match flag.as_str() {
            "--run" => &mut run,
            "--case" => &mut case,
            "--cases" => &mut list,
            "--out" => &mut out,
            "--export" => &mut export,
            "--distribution" => &mut distribution,
            "--built" => &mut built,
            "--bless-expected" => {
                if bless {
                    return Err(format!("{flag} is given twice"));
                }
                bless = true;
                continue;
            }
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
    let distributions = distribution
        .map(|list| Distribution::from_list(&list))
        .transpose()?;
    if bless
        && (case.is_some()
            || list.is_some()
            || export.is_some()
            || out.is_some()
            || built.is_some())
    {
        return Err(
            "--bless-expected takes no --case, --cases, --built, --export or --out".to_string(),
        );
    }
    if list.is_some() && case.is_some() {
        return Err("--cases takes no --case".to_string());
    }
    if export.is_some() && case.is_some() {
        return Err(
            "--export takes no --case: only a run of every case runs verify-chain".to_string(),
        );
    }
    let mut named = None;
    let mut left = Vec::new();
    let cases = if bless {
        vec!["build"]
    } else {
        match case {
            None => match &list {
                None => CASES.to_vec(),
                Some(list) => {
                    let some = chosen(list)?;
                    left.extend(CASES.iter().filter(|c| !some.contains(c)));
                    some
                }
            },
            Some(name) if name == "verify-chain" => {
                return Err(
                    "--case verify-chain is refused: it checks the records of a run of every case"
                        .to_string(),
                );
            }
            Some(name) => match CASES.iter().chain(&BY_NAME_ONLY).find(|c| **c == name) {
                Some(c) => {
                    named = Some(*c);
                    let mut cases = needs(c).to_vec();
                    cases.push(*c);
                    cases.extend(follows(c));
                    cases
                }
                None => return Err(format!("unknown case {name:?}")),
            },
        }
    };
    if export.is_some() && !cases.contains(&"verify-chain") {
        return Err("--export needs a run with the case verify-chain".to_string());
    }
    if built.is_some() && !cases.contains(&"build") {
        return Err("--built needs a run with the case build".to_string());
    }
    Ok(Args {
        run: PathBuf::from(run),
        cases,
        left,
        divided: list.is_some(),
        named,
        out: out.map(PathBuf::from),
        export: export.map(PathBuf::from),
        distributions,
        built: built.map(PathBuf::from),
        bless,
    })
}

/// Checks the folders of the arguments before any case runs: the run folder holds its files,
/// and the export folder does not exist yet but its parent does.
fn check_folders(args: &Args) -> Result<(), String> {
    check_run_folder(&args.run)?;
    if let Some(export) = &args.export {
        check_absent(export, "export")?;
        check_export_parent(export)?;
    }
    Ok(())
}

/// Checks that nothing has the path of a folder that the program makes itself.
fn check_absent(folder: &Path, what: &str) -> Result<(), String> {
    if std::fs::symlink_metadata(folder).is_ok() {
        return Err(format!("the {what} folder {} exists", folder.display()));
    }
    Ok(())
}

/// Checks that the parent of the export folder is a folder, because `verify-chain`, the last case,
/// creates only the export folder itself. The parent of a name of one part is the current folder.
fn check_export_parent(export: &Path) -> Result<(), String> {
    let parent = match export.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if std::fs::metadata(parent).is_ok_and(|m| m.is_dir()) {
        Ok(())
    } else {
        Err(format!(
            "the parent {} of the export folder is not a folder",
            parent.display()
        ))
    }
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
/// forced command `set -f; exec /usr/local/sbin/seawall-helper ask $SSH_ORIGINAL_COMMAND`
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

/// The reason that the front gives for refused words. It is the reason of the helper's tests, but the
/// front does not know the modes of the firewall units, which only root runs.
fn front_reason(words: &[String], reason: &str) -> String {
    match words.first().map(String::as_str) {
        Some("load-tables" | "load-ruleset") => "unknown mode".to_string(),
        _ => reason.to_string(),
    }
}

/// Checks the result of one refused call: exit 64, no standard output and a standard error of
/// exactly `seawall-helper: <reason>` and a newline. An error says what differed.
fn check_refusal(
    reason: &str,
    exit: Option<u32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), String> {
    let Some(exit) = exit else {
        return Err("no exit status".to_string());
    };
    let want = format!("seawall-helper: {reason}\n");
    if exit != 64 || !stdout.is_empty() || stderr != want.as_bytes() {
        return Err(format!(
            "want the refusal {reason:?} (exit 64), got exit {exit}, stdout {:?}, stderr {:?}",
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

/// A refused case that the forced command can carry: the command to send and the front's reason.
struct Sent {
    command: String,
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
                reason: front_reason(&case.words, &case.reason),
            }),
            None => not_sent += 1,
        }
    }
    (sent, not_sent)
}

/// Whether the run has everything that a pull request leaves out, as `scripts/check.sh` reads it.
fn check_all() -> bool {
    std::env::var("SEAWALL_CHECK_ALL").is_ok_and(|v| v == "true")
}

/// The cases that `refused-forced` sends as each account to a machine of the role. A planted machine
/// gets every case, and so does each machine when `all` is set. The helper and the key lines are the same
/// on every machine, so another machine gets one case: it shows that they are connected there.
fn cases_for(sent: &[Sent], role: Role, all: bool) -> &[Sent] {
    if all || role == Role::Planted {
        sent
    } else {
        &sent[..sent.len().min(1)]
    }
}

/// The account that the signed step locks. It is planted unlocked, and the fix cases leave it
/// unlocked when they reverse their fixes. The case `signed-plans` sends its plans to the planted
/// machine of the first chosen distribution, and takes the host key of the clean machine of that
/// distribution as another target's.
const LOCKED: &str = "guest";

/// Another lockable account of `protocol::tables::ACCOUNTS`: the words of the plan that the block does
/// not name.
const OTHER_ACCOUNT: &str = "user";

/// The object of the step `account_lock`.
const OBJECT: &str = "/etc/shadow";

/// The seed of the Ed25519 key that no approvers file enrolls.
const UNKNOWN_SEED: [u8; 32] = [0x5a; 32];

/// How long a signed block stays valid, from the range host's clock.
const VALID_FOR: u64 = 3600;

/// How long before the range host's clock the expired block ended.
const EXPIRED_AGO: u64 = 86_400;

/// The names of the fields of a shadow line, in their order.
const SHADOW_FIELDS: [&str; 9] = [
    "name",
    "password",
    "last change",
    "minimum age",
    "maximum age",
    "warning period",
    "inactivity period",
    "expiration date",
    "reserved",
];

/// The SHA-256 fingerprint of a host key, as a block's `host-key` carries it.
fn host_key_fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// The block of `account_lock <account>` with no guard delay, as the gateway builds it.
fn account_lock_block(
    target: &str,
    host_key: String,
    plan_id: &str,
    account: &str,
    not_after: u64,
) -> PlanBlock {
    fixes::with_recipe(PlanBlock {
        target: target.to_string(),
        host_key,
        plan_id: plan_id.to_string(),
        finding: Finding {
            check: "default-account-unlocked".to_string(),
            item: Some(account.to_string()),
        },
        step: StepType::AccountLock,
        args: vec![account.to_string()],
        guard: None,
        recipe: String::new(),
        not_after,
        nonce: random_hex(16),
    })
}

/// The standard input of a signed `apply`, in the executor's form: the lines of the block,
/// then the armored `SSHSIG` of the key over them, in the namespace `seawall-plan` with `sha512`,
/// ending in exactly one line feed.
fn signed_input(block: &PlanBlock, key: &PrivateKey) -> Result<Vec<u8>, String> {
    signed_input_with(block, |bytes| file_signature(key, bytes))
}

/// [`signed_input`] with the signature that `sign` makes over the block's bytes.
fn signed_input_with(
    block: &PlanBlock,
    sign: impl FnOnce(&[u8]) -> ssh_key::Result<SshSig>,
) -> Result<Vec<u8>, String> {
    let mut input = block
        .to_bytes()
        .map_err(|e| format!("the block of {} does not have its form: {e}", block.plan_id))?;
    let signature = armored(&block.plan_id, sign(&input))?;
    input.extend_from_slice(signature.as_bytes());
    Ok(input)
}

/// The signature of a key file over the bytes of a block.
fn file_signature(key: &PrivateKey, bytes: &[u8]) -> ssh_key::Result<SshSig> {
    key.sign(NAMESPACE, HashAlg::Sha512, bytes)
}

/// The armored text of the signature of a plan's block, ending in exactly one line feed.
fn armored(plan_id: &str, signature: ssh_key::Result<SshSig>) -> Result<String, String> {
    signature
        .and_then(|sig| sig.to_pem(LineEnding::LF))
        .map(|text| format!("{}\n", text.trim_end_matches('\n')))
        .map_err(|e| format!("cannot sign the block of {plan_id}: {e}"))
}

/// The seed of the emulated hardware key of the case `hardware-keys-only`.
const HARDWARE_SEED: [u8; 32] = [0x3c; 32];

/// The key id of the emulated hardware key.
const HARDWARE_ID: &str = "range-hardware";

/// The application string of a hardware key that `ssh-keygen` makes.
const HARDWARE_APPLICATION: &str = "ssh:";

/// The flag of a hardware signature that says that the key was touched.
const TOUCHED: u8 = 0x01;

/// The public key of the emulated hardware key, `sk-ssh-ed25519@openssh.com`.
fn hardware_public() -> KeyData {
    let pair = Ed25519Keypair::from_seed(&HARDWARE_SEED);
    KeyData::SkEd25519(SkEd25519::new(pair.public, HARDWARE_APPLICATION))
}

/// The approvers file of the case: the line `hardware-keys-only` and the emulated hardware key.
fn hardware_approvers() -> Result<String, String> {
    let line = PublicKey::new(hardware_public(), "")
        .to_openssh()
        .map_err(|e| format!("cannot encode the emulated hardware key: {e}"))?;
    Ok(format!(
        "{HARDWARE_KEYS_ONLY}\n{HARDWARE_ID} {}\n",
        line.trim_end()
    ))
}

/// The value of `approver_keys` on a machine with [`hardware_approvers`].
fn hardware_fact() -> String {
    format!(
        "{HARDWARE_KEYS_ONLY}\n{HARDWARE_ID} {}\n",
        PublicKey::new(hardware_public(), "").fingerprint(HashAlg::Sha256)
    )
}

/// The signature over the bytes that a touched hardware key makes (PROTOCOL.u2f). The key signs
/// the SHA-256 of its application, the flags, the counter and the SHA-256 of the signed data. The
/// seed stands for the device, so this also shows that the key type does not prove a device.
fn hardware_signature(bytes: &[u8]) -> ssh_key::Result<SshSig> {
    // The bound gives the signing method of the trait's parent, which `ssh_key` does not export.
    fn raw(key: &impl SigningKey, message: &[u8]) -> Vec<u8> {
        key.sign(message).as_bytes().to_vec()
    }
    let counter = 1u32.to_be_bytes();
    let data = SshSig::signed_data(NAMESPACE, HashAlg::Sha512, bytes)?;
    let mut message = Sha256::digest(HARDWARE_APPLICATION).to_vec();
    message.push(TOUCHED);
    message.extend_from_slice(&counter);
    message.extend_from_slice(&Sha256::digest(&data));
    let pair = Ed25519Keypair::from_seed(&HARDWARE_SEED);
    let mut signature = raw(&PrivateKey::from(pair), &message);
    signature.push(TOUCHED);
    signature.extend_from_slice(&counter);
    let signature = Signature::new(ssh_key::Algorithm::SkEd25519, signature)?;
    SshSig::new(hardware_public(), NAMESPACE, HashAlg::Sha512, signature)
}

/// The error of a case that puts something back at its end: the first error, and with it the error
/// of putting it back.
fn with_put_back(result: Result<(), String>, put_back: Result<(), String>) -> Result<(), String> {
    match (result, put_back) {
        (Err(e), Err(back)) => Err(format!("{e}; and putting it back failed: {back}")),
        (result, put_back) => result.and(put_back),
    }
}

/// The Ed25519 key of [`UNKNOWN_SEED`].
fn unknown_key() -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&UNKNOWN_SEED))
}

/// Lower-case hexadecimal digits of the number of random bytes.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fresh plan id: the prefix, a dash and 16 random hexadecimal digits.
fn plan_id(prefix: &str) -> String {
    format!("{prefix}-{}", random_hex(8))
}

/// A fresh plan id of the case `signed-plans`.
fn new_plan_id() -> String {
    plan_id("signed")
}

/// The command of `apply account_lock <account> <plan id>`.
fn apply_command(account: &str, plan_id: &str) -> String {
    format!("apply account_lock {account} {plan_id}")
}

/// The command of `apply cancel account_lock <account> <plan id>`.
fn cancel_command(account: &str, plan_id: &str) -> String {
    format!("apply cancel account_lock {account} {plan_id}")
}

/// A plan that the helper must refuse: the reason, the command and the standard input.
struct RefusedPlan {
    reason: &'static str,
    plan_id: String,
    command: String,
    input: Option<Vec<u8>>,
}

/// The refused plans of the case `signed-plans` for the machine, each with a plan id and a nonce of
/// its own, in the order that the case sends them. `now` is the range host's clock.
fn refused_plans(
    machine: &Target,
    other: &Target,
    approver: &PrivateKey,
    now: u64,
) -> Result<Vec<RefusedPlan>, String> {
    let own_key = host_key_fingerprint(&machine.host_key);
    let other_key = host_key_fingerprint(&other.host_key);
    let unknown = unknown_key();
    let plan_id = new_plan_id();
    let mut plans = vec![RefusedPlan {
        reason: "signature_missing",
        command: apply_command(LOCKED, &plan_id),
        plan_id,
        input: None,
    }];
    let signed: [(&'static str, &str, &String, u64, &PrivateKey); 4] = [
        (
            "plan_mismatch",
            OTHER_ACCOUNT,
            &own_key,
            now + VALID_FOR,
            approver,
        ),
        (
            "plan_expired",
            LOCKED,
            &own_key,
            now - EXPIRED_AGO,
            approver,
        ),
        ("key_unknown", LOCKED, &own_key, now + VALID_FOR, &unknown),
        (
            "host_key_mismatch",
            LOCKED,
            &other_key,
            now + VALID_FOR,
            approver,
        ),
    ];
    for (reason, words, host_key, not_after, key) in signed {
        let plan_id = new_plan_id();
        let block =
            account_lock_block(&machine.name, host_key.clone(), &plan_id, LOCKED, not_after);
        plans.push(RefusedPlan {
            reason,
            command: apply_command(words, &plan_id),
            plan_id,
            input: Some(signed_input(&block, key)?),
        });
    }
    Ok(plans)
}

/// Checks the result of a write call that must succeed: exit 0 and no standard output.
fn check_done(exit: Option<u32>, stdout: &[u8], stderr: &[u8]) -> Result<(), String> {
    if exit == Some(0) && stdout.is_empty() && stderr.is_empty() {
        return Ok(());
    }
    Err(format!(
        "want exit 0 and no output, got exit {exit:?}, stdout {:?}, stderr {:?}",
        String::from_utf8_lossy(&stdout[..stdout.len().min(300)]),
        String::from_utf8_lossy(&stderr[..stderr.len().min(300)]),
    ))
}

/// One line of `signed-plans.jsonl`: one helper call of the case `signed-plans`. `role` is the
/// reason of a refused plan, `signed`, `replayed`, `cancel` or `cancelled`; `call` is `apply`,
/// `cancel` or `reverse`. The
/// standard error goes in without its last line feed, and the standard output only as whether it
/// was empty. `changed` says whether the object differs from its state before the call, and is
/// null when the case did not read it. The keys are in name order, with or without the
/// `preserve_order` feature of `serde_json`.
fn call_line(
    plan: &str,
    role: &str,
    call: &str,
    exit: Option<u32>,
    stdout: &[u8],
    stderr: &[u8],
    changed: Option<bool>,
) -> String {
    let stderr = String::from_utf8_lossy(stderr);
    let stderr = stderr.strip_suffix('\n').unwrap_or(&stderr);
    let mut line = serde_json::Map::new();
    line.insert("call".into(), call.into());
    line.insert("changed".into(), changed.into());
    line.insert("exit".into(), exit.into());
    line.insert("plan".into(), plan.into());
    line.insert("role".into(), role.into());
    line.insert("stderr".into(), stderr.into());
    line.insert("stdout_empty".into(), stdout.is_empty().into());
    serde_json::Value::Object(line).to_string()
}

/// The file of the call lines, or nothing without `--out`.
struct CallRecord {
    file: Option<(PathBuf, std::fs::File)>,
}

impl CallRecord {
    /// Creates the folder when it is missing and the file [`CALLS_FILE`] in it, empty.
    fn open(out: Option<&Path>) -> Result<CallRecord, String> {
        let Some(out) = out else {
            return Ok(CallRecord { file: None });
        };
        std::fs::create_dir_all(out)
            .map_err(|e| format!("cannot create {}: {e}", out.display()))?;
        let path = out.join(CALLS_FILE);
        let file = std::fs::File::create(&path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        Ok(CallRecord {
            file: Some((path, file)),
        })
    }

    /// Appends one line at once, so that a failed run keeps the lines before the failure.
    fn write(&mut self, line: &str) -> Result<(), String> {
        use std::io::Write;
        let Some((path, file)) = &mut self.file else {
            return Ok(());
        };
        file.write_all(format!("{line}\n").as_bytes())
            .and_then(|()| file.flush())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }
}

/// The state of the step's object that a refused plan must leave as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectState {
    sha256: String,
    mode: String,
    owner: String,
    inode: String,
}

impl ObjectState {
    /// The state from the output of `sha256sum <object>` and of `stat -c '%a %u:%g %i' <object>`.
    fn parse(sha256sum: &[u8], stat: &[u8]) -> Result<ObjectState, String> {
        let sum = std::str::from_utf8(sha256sum).unwrap_or("");
        let sha256 = sum
            .split_whitespace()
            .next()
            .filter(|s| s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
            .ok_or_else(|| format!("sha256sum printed no SHA-256: {sum:?}"))?;
        let text = std::str::from_utf8(stat).unwrap_or("");
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [mode, owner, inode] = fields.as_slice() else {
            return Err(format!("stat printed no mode, owner and inode: {text:?}"));
        };
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
        let owner_ok = owner
            .split_once(':')
            .is_some_and(|(u, g)| digits(u) && digits(g));
        if !digits(mode) || !owner_ok || !digits(inode) {
            return Err(format!("stat printed no mode, owner and inode: {text:?}"));
        }
        Ok(ObjectState {
            sha256: sha256.to_string(),
            mode: mode.to_string(),
            owner: owner.to_string(),
            inode: inode.to_string(),
        })
    }

    /// The names of the parts that differ from the other state, the inode only when asked.
    fn differences(&self, other: &ObjectState, inode: bool) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.sha256 != other.sha256 {
            names.push("SHA-256");
        }
        if self.mode != other.mode {
            names.push("mode");
        }
        if self.owner != other.owner {
            names.push("owner");
        }
        if inode && self.inode != other.inode {
            names.push("inode");
        }
        names
    }
}

/// The step's object as the admin channel read it: its state, and the bytes of the shadow file
/// for the message of a difference, which never prints them.
struct Snapshot {
    state: ObjectState,
    shadow: Vec<u8>,
}

/// The account's line of a shadow file, without its line feed.
fn shadow_line<'a>(shadow: &'a [u8], account: &str) -> Option<&'a [u8]> {
    shadow.split(|&c| c == b'\n').find(|line| {
        line.strip_prefix(account.as_bytes())
            .is_some_and(|r| r.first() == Some(&b':'))
    })
}

/// Where the account's lines of two shadow files differ, by field name only.
fn shadow_difference(before: &[u8], after: &[u8], account: &str) -> String {
    let (Some(before), Some(after)) = (shadow_line(before, account), shadow_line(after, account))
    else {
        return format!("the {account} line of {OBJECT} is missing");
    };
    let before: Vec<&[u8]> = before.split(|&c| c == b':').collect();
    let after: Vec<&[u8]> = after.split(|&c| c == b':').collect();
    if before.len() != after.len() {
        return format!("the {account} line of {OBJECT} has another number of fields");
    }
    let names: Vec<&str> = before
        .iter()
        .zip(&after)
        .enumerate()
        .filter(|(_, (b, a))| b != a)
        .map(|(i, _)| SHADOW_FIELDS.get(i).copied().unwrap_or("an extra field"))
        .collect();
    if names.is_empty() {
        format!("the {account} line of {OBJECT} is the same, so another line differs")
    } else {
        format!(
            "the {account} line of {OBJECT} differs in: {}",
            names.join(", ")
        )
    }
}

/// Checks that the object after a step equals the object before it: the SHA-256, the mode, the
/// owner, and the inode when asked. A different SHA-256 also names the fields of the [`LOCKED`] line
/// that differ.
fn compare(
    machine: &str,
    after_what: &str,
    before: &Snapshot,
    after: &Snapshot,
    inode: bool,
) -> Result<(), String> {
    let names = before.state.differences(&after.state, inode);
    if names.is_empty() {
        return Ok(());
    }
    let mut message = format!(
        "{machine}: after {after_what}, the {} of {OBJECT} changed: {:?} before, {:?} after",
        names.join(", "),
        before.state,
        after.state
    );
    if names.contains(&"SHA-256") {
        message.push_str("; ");
        message.push_str(&shadow_difference(&before.shadow, &after.shadow, LOCKED));
    }
    Err(message)
}

/// The units of the apt jobs that a `default` machine keeps. An upgrade of theirs can restart a
/// service during a case.
const APT_UNITS: [&str; 2] = ["apt-daily-upgrade.service", "unattended-upgrades.service"];

/// The line on the apt jobs of a default machine after a failed case: the state of each unit of
/// [`APT_UNITS`] from the output of `systemctl is-active`, or why the read failed.
fn apt_jobs_line(machine: &str, read: &Result<[Vec<u8>; 2], String>) -> String {
    match read {
        Ok(outputs) => {
            let states: Vec<String> = APT_UNITS
                .iter()
                .zip(outputs)
                .map(|(unit, output)| {
                    let text = String::from_utf8_lossy(output);
                    let state = text.lines().next().unwrap_or("").trim();
                    let state = if state.is_empty() { "unknown" } else { state };
                    format!("{unit} is {state}")
                })
                .collect();
            format!("range-test: {machine}: {}", states.join(", "))
        }
        Err(e) => format!("range-test: {machine}: cannot read the state of the apt jobs: {e}"),
    }
}

/// The form of a call: the machine suite, which is the default, the programs of its case `build` alone, the
/// domain suite, the copies suite, or one request to the lookup service.
#[derive(Debug, PartialEq, Eq)]
enum Form {
    Machines,
    Build,
    Domain,
    Copies,
    LookupRequest,
}

/// The form that the flags name. The value of a flag is never taken for a flag.
fn form(args: &[String]) -> Form {
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--suite" if rest.next().is_some_and(|name| name == "copies") => return Form::Copies,
            // An unknown suite too: the domain suite refuses it.
            "--suite" => return Form::Domain,
            "--lookup-request" => return Form::LookupRequest,
            "--build" => return Form::Build,
            "--bless-expected" => {}
            _ => {
                rest.next();
            }
        }
    }
    Form::Machines
}

/// The socket of `--lookup-request <socket>`, which takes no other argument.
fn lookup_socket(args: &[String]) -> Result<PathBuf, String> {
    match args {
        [flag, socket] if flag == "--lookup-request" => Ok(PathBuf::from(socket)),
        _ => Err("--lookup-request takes a socket and no other argument".to_string()),
    }
}

/// The folder of `--build <folder>`, which must not exist, and the programs to build: those that the cases of
/// `--cases` use, or every program without it. It takes no other argument.
fn build_folder(args: &[String]) -> Result<(PathBuf, Programs), String> {
    let (folder, cases) = match args {
        [flag, folder] if flag == "--build" => (folder, Vec::new()),
        [flag, folder, cases, list] if flag == "--build" && cases == "--cases" => {
            (folder, chosen(list)?)
        }
        _ => return Err("--build takes a folder, and no other argument but --cases".to_string()),
    };
    let folder = PathBuf::from(folder);
    check_absent(&folder, "build")?;
    Ok((folder, Programs::of(&cases)))
}

/// `--build`: makes the programs of the case `build` in the folder, for a later run with `--built`.
#[cfg(target_os = "linux")]
fn build_only(args: &[String]) {
    let (folder, programs) = match build_folder(args) {
        Ok(build) => build,
        Err(e) => {
            eprintln!("seawall-range-test: {e}");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    let built = xtask::programs::BuildPlaces::of_the_tree()
        .and_then(|places| xtask::programs::build(&places, &folder, programs));
    if let Err(e) = built {
        println!("range-test: FAIL build: {e}");
        std::process::exit(1);
    }
    println!("range-test: built {}", folder.display());
}

#[cfg(not(target_os = "linux"))]
fn build_only(_: &[String]) {
    eprintln!("seawall-range-test: Linux only");
    std::process::exit(64);
}

/// The domain suite and `--lookup-request` run on every host, every other form on Linux only.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match form(&args) {
        Form::Machines => return machines(&args),
        Form::Build => return build_only(&args),
        Form::Domain => domain::parse_args(&args).map(|args| domain::main(&args)),
        Form::Copies => copies::parse_args(&args).and_then(copies::main),
        Form::LookupRequest => lookup_socket(&args).map(|socket| domain::request::main(&socket)),
    };
    std::process::exit(result.unwrap_or_else(|e| {
        eprintln!("seawall-range-test: {e}");
        eprintln!("{}", domain::USAGE);
        eprintln!("{}", copies::USAGE);
        2
    }));
}

#[cfg(not(target_os = "linux"))]
fn machines(_: &[String]) {
    eprintln!("seawall-range-test: Linux only");
    std::process::exit(64);
}

#[cfg(target_os = "linux")]
fn machines(args: &[String]) {
    let args = match parse_args(args).and_then(|a| check_folders(&a).map(|()| a)) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("seawall-range-test: {e}");
            eprintln!("{USAGE}");
            eprintln!("{}", domain::USAGE);
            eprintln!("{}", copies::USAGE);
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
    let mut ctx = match tools::Ctx::new(&args.run, args.distributions.as_deref()) {
        Ok(ctx) => ctx,
        Err(e) => {
            println!("FAIL setup: {e}");
            println!("range-test: FAIL setup");
            std::process::exit(1);
        }
    };
    let fail = |ctx: tools::Ctx, case: &str, e: String| -> ! {
        println!("FAIL {case}: {e}");
        for line in ctx.log_tails() {
            println!("{line}");
        }
        for line in runtime.block_on(linux::apt_jobs(&ctx)) {
            println!("{line}");
        }
        // Stops the services and removes the scratch folder before the exit.
        drop(ctx);
        println!("range-test: FAIL {case}");
        std::process::exit(1);
    };
    for case in &args.left {
        println!("range-test: left out: {case}");
    }
    for step in steps(&args.cases, args.divided) {
        if let Some(why) = left_out(step[0], args.named) {
            println!("skip {}: {why}", step[0]);
            continue;
        }
        let results = runtime.block_on(linux::run_step(&mut ctx, &step, &args));
        let (lines, failed) = verdicts(&step, results);
        for line in lines {
            println!("{line}");
        }
        if let Some((case, e)) = failed {
            fail(ctx, case, e);
        }
    }
    if args.bless {
        match expected::linux::bless(&mut ctx) {
            Ok(paths) => {
                for path in paths {
                    println!("range-test: wrote {}", path.display());
                }
            }
            Err(e) => fail(ctx, "bless-expected", e),
        }
    }
    drop(ctx);
    println!("range-test: PASS");
}

/// The key exchanges that the SSH client offers, best first: those that russh offers by default,
/// with the three NIST ECDH exchanges after Curve25519, as `preferred` of
/// `crates/gateway/src/ssh.rs`. The clean machines offer FIPS-approved key exchanges only.
const KEX_ORDER: &[kex::Name] = &[
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// The SSH session and the cases that use it. The session connects through [`connect`] and follows
/// `run_command` of `crates/gateway/src/read.rs` without linking the gateway, which later cases test.
#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use russh::client::Handle;
    use russh::keys::PrivateKey;
    use russh::{ChannelMsg, Disconnect};

    use std::os::unix::fs::FileTypeExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::agent::Agent;
    use super::connect::{self, Pin};
    use super::fixes::Reloads;
    use super::tools::{Ctx, Outcome, Role};
    use super::{
        APT_UNITS, Account, Args, CallRecord, LOCKED, OBJECT, ObjectState, PlanBlock, Snapshot,
        Target, VALID_FOR, account_lock_block, apply_command, apt_jobs_line, call_line,
        cancel_command, cases_for, check_all, check_done, check_refusal, compare,
        hardware_approvers, hardware_fact, hardware_signature, host_key_fingerprint, load_scope,
        new_plan_id, refused_plans, sent_cases, signed_input, signed_input_with, with_put_back,
    };
    use protocol::parse::approvers::HARDWARE_KEYS_ONLY;

    /// How long one call may take.
    const CALL_TIMEOUT: Duration = Duration::from_secs(120);
    /// The most bytes of standard output, and of standard error, that a call keeps.
    const MAX_OUTPUT: usize = 64 * 1024;

    /// A signed-in session to one machine as one account.
    pub(crate) struct Session {
        handle: Handle<Pin>,
        what: String,
    }

    /// The exit status and the output of one call.
    pub(crate) struct Output {
        pub(crate) exit: Option<u32>,
        pub(crate) stdout: Vec<u8>,
        pub(crate) stderr: Vec<u8>,
    }

    impl Session {
        /// Connects as `connect::connect` does, and prints one line when it took more than one try.
        pub(crate) async fn connect(
            target: &Target,
            account: Account,
            key: Arc<PrivateKey>,
        ) -> Result<Session, String> {
            let what = format!("{} as {}", target.name, account.user());
            let (handle, attempts) = connect::connect(
                target,
                account.user(),
                key,
                CALL_TIMEOUT,
                connect::RETRY_LIMIT,
            )
            .await
            .map_err(|e| format!("{what}: {e}"))?;
            if attempts > 1 {
                println!("range-test: {what}: connected after {attempts} attempts");
            }
            Ok(Session { handle, what })
        }

        /// Runs one command on its own channel and reads it until the channel closes. The bytes of
        /// `stdin` go to the command's standard input, and the end of input follows them, as the
        /// executor sends a signed plan to `apply`. With `None`, the end of input follows at once.
        pub(crate) async fn call(
            &mut self,
            command: &str,
            stdin: Option<&[u8]>,
        ) -> Result<Output, String> {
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
                // A command that ended at once can have closed the channel already: its result
                // below tells what happened.
                if let Some(input) = stdin {
                    let _ = channel.data(input).await;
                }
                let _ = channel.eof().await;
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

        pub(crate) async fn disconnect(self) {
            let _ = self
                .handle
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
        }
    }

    pub(crate) fn load_key(run: &Path, account: Account) -> Result<Arc<PrivateKey>, String> {
        let path = run.join(account.key_file());
        russh::keys::load_secret_key(&path, None)
            .map(Arc::new)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// `inspect pending` as `seawall-read` on one machine: the standard output of a call that
    /// exits 0.
    async fn pending(target: &Target, key: Arc<PrivateKey>) -> Result<Vec<u8>, String> {
        inspect(target, key, "inspect pending").await
    }

    /// One `inspect` command as `seawall-read` on one machine: the standard output of a call
    /// that exits 0.
    pub(crate) async fn inspect(
        target: &Target,
        key: Arc<PrivateKey>,
        command: &str,
    ) -> Result<Vec<u8>, String> {
        let mut session = Session::connect(target, Account::Read, key).await?;
        let result = session.call(command, None).await;
        let what = session.what.clone();
        session.disconnect().await;
        let out = result?;
        if out.exit != Some(0) {
            return Err(format!(
                "{what}: {command} exited {:?}: {}",
                out.exit,
                String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(300)])
            ));
        }
        Ok(out.stdout)
    }

    /// The case `refused-forced`: each case of [`cases_for`], through the forced command of
    /// each account on each machine of the chosen distributions, is refused by the front, and
    /// `inspect pending` reads the same on each machine before and
    /// after. On each clean machine, it reads `none`.
    pub async fn refused_forced(ctx: &Ctx) -> Result<Outcome, String> {
        let run = ctx.run.as_path();
        let all = read_scope(run)?;
        let mut targets = Vec::new();
        for machine in ctx.of(&[Role::Default, Role::Clean, Role::Planted]) {
            targets.push((find(&all, &machine.name)?.clone(), machine.role));
        }
        let clean: Vec<&str> = ctx
            .of(&[Role::Clean])
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        let read_key = load_key(run, Account::Read)?;
        let write_key = load_key(run, Account::Write)?;
        let (sent, not_sent) = sent_cases();
        let everywhere = check_all();
        for (target, role) in &targets {
            println!(
                "range-test: refused-forced sends {} of {} cases as each account to {}; {not_sent} cases cannot pass the forced command and are not sent",
                cases_for(&sent, *role, everywhere).len(),
                sent.len(),
                target.name
            );
        }
        if sent.is_empty() {
            return Err("no case was sent".to_string());
        }
        let mut before = Vec::new();
        for (target, _) in &targets {
            let pending = pending(target, Arc::clone(&read_key)).await?;
            if clean.contains(&target.name.as_str())
                && String::from_utf8_lossy(&pending).trim_end_matches('\n') != "none"
            {
                return Err(format!(
                    "pending on the clean machine {} is {:?}, not none",
                    target.name,
                    String::from_utf8_lossy(&pending)
                ));
            }
            before.push(pending);
        }
        for (target, role) in &targets {
            for account in Account::ALL {
                let key = match account {
                    Account::Read => Arc::clone(&read_key),
                    Account::Write => Arc::clone(&write_key),
                };
                let mut session = Session::connect(target, account, key).await?;
                let mut result = Ok(());
                for case in cases_for(&sent, *role, everywhere) {
                    result = match session.call(&case.command, None).await {
                        Ok(out) => check_refusal(&case.reason, out.exit, &out.stdout, &out.stderr)
                            .map_err(|e| format!("{}: {:?}: {e}", session.what, case.command)),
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
        for ((target, _), before) in targets.iter().zip(&before) {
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
        Ok(Outcome::Done)
    }

    /// The targets of the run's `scope.toml`.
    pub(crate) fn read_scope(run: &Path) -> Result<Vec<Target>, String> {
        let path = run.join("scope.toml");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        load_scope(&text)
    }

    /// The target of that name in the scope file.
    fn find<'a>(targets: &'a [Target], name: &str) -> Result<&'a Target, String> {
        targets
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| format!("scope.toml has no target {name}"))
    }

    /// The range host's clock, in Unix seconds.
    fn now() -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| format!("the clock is before 1970: {e}"))
    }

    /// The file that [`probe`] writes, reads back and removes.
    const PROBE_FILE: &str = "/run/seawall-range-test.probe";

    /// Checks the admin channel before the case uses it: a file written through it reads back
    /// the same, and a program run through it removes the file.
    async fn probe(agent: &mut Agent, machine: &str) -> Result<(), String> {
        let bytes = format!("seawall-range-test {}\n", super::random_hex(16));
        agent.write_file(PROBE_FILE, bytes.as_bytes()).await?;
        let back = agent.read_file(PROBE_FILE).await?;
        let removed = agent.exec("/usr/bin/rm", &["-f", PROBE_FILE]).await?;
        if back != bytes.as_bytes() {
            return Err(format!(
                "{machine}: the admin channel read back other bytes from {PROBE_FILE}"
            ));
        }
        if removed.exit != 0 {
            return Err(format!(
                "{machine}: rm -f {PROBE_FILE} exited {}",
                removed.exit
            ));
        }
        Ok(())
    }

    /// The step's object through the admin channel: `sha256sum` and `stat` of it, and its bytes,
    /// which stay in memory.
    async fn snapshot(agent: &mut Agent, machine: &str) -> Result<Snapshot, String> {
        let sum = agent.exec("/usr/bin/sha256sum", &[OBJECT]).await?;
        let stat = agent
            .exec("/usr/bin/stat", &["-c", "%a %u:%g %i", OBJECT])
            .await?;
        for (program, run) in [("sha256sum", &sum), ("stat", &stat)] {
            if run.exit != 0 {
                return Err(format!(
                    "{machine}: {program} {OBJECT} exited {}: {}",
                    run.exit,
                    String::from_utf8_lossy(&run.stderr[..run.stderr.len().min(300)])
                ));
            }
        }
        let state =
            ObjectState::parse(&sum.stdout, &stat.stdout).map_err(|e| format!("{machine}: {e}"))?;
        let shadow = agent.read_file(OBJECT).await?;
        Ok(Snapshot { state, shadow })
    }

    /// The range's test approver key, which has no passphrase.
    pub(crate) fn approver_key(run: &Path) -> Result<PrivateKey, String> {
        let path = run.join("approver_ed25519");
        russh::keys::load_secret_key(&path, None).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The socket of the admin channel of a machine.
    pub(crate) fn admin_socket(run: &Path, machine: &str) -> Result<PathBuf, String> {
        let socket = run.join(format!("{machine}.qga"));
        if !std::fs::metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
            return Err(format!(
                "{} is not the socket of the admin channel of {machine}",
                socket.display()
            ));
        }
        Ok(socket)
    }

    /// The approvers file of a machine.
    const APPROVERS: &str = "/etc/seawall-target/approvers";

    /// The case `hardware-keys-only` on the planted machine of the first chosen distribution. It
    /// changes the machine's approvers file, and puts the first file back also after a failure.
    pub async fn hardware_keys_only(ctx: &Ctx) -> Result<Outcome, String> {
        let run = ctx.run.as_path();
        let targets = read_scope(run)?;
        let machine = find(&targets, &ctx.first(Role::Planted)?.name)?;
        let approver = approver_key(run)?;
        let read_key = load_key(run, Account::Read)?;
        let write_key = load_key(run, Account::Write)?;
        let socket = admin_socket(run, &machine.name)?;
        let mut agent = Agent::connect(&socket, &machine.name).await?;
        probe(&mut agent, &machine.name).await?;
        let first = agent.read_file(APPROVERS).await?;
        if first.starts_with(format!("{HARDWARE_KEYS_ONLY}\n").as_bytes()) {
            return Err(format!(
                "{}: {APPROVERS} already starts with {HARDWARE_KEYS_ONLY}: an earlier run did not \
                 put the first file back",
                machine.name
            ));
        }
        let first_fact = inspect(machine, Arc::clone(&read_key), "inspect approver_keys").await?;
        let mut session = Session::connect(machine, Account::Write, write_key).await?;
        let result = hardware_steps(
            &mut session,
            &mut agent,
            machine,
            &read_key,
            &approver,
            &first,
        )
        .await;
        session.disconnect().await;
        let put_back = put_approvers(&mut agent, machine, &read_key, &first, &first_fact).await;
        with_put_back(result, put_back)?;
        Ok(Outcome::Done)
    }

    /// Writes the approvers file of the machine and checks the fact `approver_keys` after it.
    async fn put_approvers(
        agent: &mut Agent,
        machine: &Target,
        read_key: &Arc<PrivateKey>,
        file: &[u8],
        fact: &[u8],
    ) -> Result<(), String> {
        agent.write_file(APPROVERS, file).await?;
        let now = inspect(machine, Arc::clone(read_key), "inspect approver_keys").await?;
        if now != fact {
            return Err(format!(
                "{}: approver_keys is {:?}, not {:?}",
                machine.name,
                String::from_utf8_lossy(&now),
                String::from_utf8_lossy(fact)
            ));
        }
        Ok(())
    }

    /// The steps of `hardware-keys-only`: the refusals of the file key, then the plan of the
    /// emulated hardware key and its reverse.
    async fn hardware_steps(
        session: &mut Session,
        agent: &mut Agent,
        machine: &Target,
        read_key: &Arc<PrivateKey>,
        approver: &PrivateKey,
        first_file: &[u8],
    ) -> Result<(), String> {
        let not_after = now()? + VALID_FOR;
        let new_block = |plan_id: &str| {
            account_lock_block(
                &machine.name,
                host_key_fingerprint(&machine.host_key),
                plan_id,
                LOCKED,
                not_after,
            )
        };
        let hardware = hardware_approvers()?;
        let before = snapshot(agent, &machine.name).await?;

        // The file key signs outside `seawall`, as a signature that was made elsewhere.
        let plan_id = new_plan_id();
        let apply = apply_command(LOCKED, &plan_id);
        let input = signed_input(&new_block(&plan_id), approver)?;
        let both = [hardware.as_bytes(), first_file].concat();
        for (file, fact, reason) in [
            (hardware.as_bytes(), hardware_fact(), "key_unknown"),
            // Somebody adds the file key's line. The same plan is still refused.
            (
                &both[..],
                "invalid file_key\n".to_string(),
                "approvers_file_invalid",
            ),
        ] {
            put_approvers(agent, machine, read_key, file, fact.as_bytes()).await?;
            let out = session.call(&apply, Some(&input)).await?;
            check_refusal(
                &format!("refused: {reason}"),
                out.exit,
                &out.stdout,
                &out.stderr,
            )
            .map_err(|e| format!("{}: {apply:?}: {e}", session.what))?;
            let after = snapshot(agent, &machine.name).await?;
            compare(
                &machine.name,
                &format!("the {reason} refusal"),
                &before,
                &after,
                true,
            )?;
            println!("range-test: hardware-keys-only: the file key's plan: {reason}");
        }

        put_approvers(
            agent,
            machine,
            read_key,
            hardware.as_bytes(),
            hardware_fact().as_bytes(),
        )
        .await?;
        let plan_id = new_plan_id();
        let apply = apply_command(LOCKED, &plan_id);
        let input = signed_input_with(&new_block(&plan_id), hardware_signature)?;
        // Once the apply is sent, the reverse always runs, so that the account is not left locked.
        let applied = session.call(&apply, Some(&input)).await.and_then(|out| {
            check_done(out.exit, &out.stdout, &out.stderr)
                .map_err(|e| format!("{}: {apply:?}: {e}", session.what))
        });
        let state = inspect(
            machine,
            Arc::clone(read_key),
            &format!("inspect account_state {LOCKED}"),
        )
        .await;
        let reverse = format!("reverse {plan_id}");
        let reversed = session.call(&reverse, None).await.and_then(|out| {
            check_done(out.exit, &out.stdout, &out.stderr)
                .map_err(|e| format!("{}: {reverse:?}: {e}", session.what))
        });
        applied?;
        reversed?;
        let state = state?;
        if state != b"locked\n" {
            return Err(format!(
                "{}: account_state {LOCKED} after the hardware key's plan is {:?}, not locked",
                machine.name,
                String::from_utf8_lossy(&state)
            ));
        }
        let after = snapshot(agent, &machine.name).await?;
        compare(
            &machine.name,
            "the reverse of the hardware key's plan",
            &before,
            &after,
            false,
        )?;
        println!("range-test: hardware-keys-only: the hardware key's plan applied and reversed");
        Ok(())
    }

    /// The case `signed-plans` on the planted machine of the first chosen distribution, with the
    /// host key of the clean machine of that distribution as another target's: each refused plan
    /// is refused with its
    /// reason and leaves the object as it was, the signed plan applies and its reverse restores
    /// the object, the same signed plan sent again is refused as replayed, a second signed plan is
    /// cancelled and then refused as replayed, and `inspect pending` reads the same before and
    /// after. With `out`, each call writes its line to `<out>/signed-plans.jsonl` as soon as the
    /// case has what the line needs.
    pub async fn signed_plans(ctx: &Ctx, out: Option<&Path>) -> Result<Outcome, String> {
        // Emptied first, so that a run that fails before its first call leaves no earlier lines.
        let mut record = CallRecord::open(out)?;
        let run = ctx.run.as_path();
        let targets = read_scope(run)?;
        let machine = find(&targets, &ctx.first(Role::Planted)?.name)?;
        let other = find(&targets, &ctx.first(Role::Clean)?.name)?;
        let read_key = load_key(run, Account::Read)?;
        let write_key = load_key(run, Account::Write)?;
        let approver = approver_key(run)?;
        let socket = admin_socket(run, &machine.name)?;

        let now = now()?;
        let refused = refused_plans(machine, other, &approver, now)?;
        let plan_id = new_plan_id();
        let block = |plan_id: &str| {
            account_lock_block(
                &machine.name,
                host_key_fingerprint(&machine.host_key),
                plan_id,
                LOCKED,
                now + VALID_FOR,
            )
        };
        let signed = signed_input(&block(&plan_id), &approver)?;
        let cancelled = block(&new_plan_id());
        let cancelled_input = signed_input(&cancelled, &approver)?;
        println!(
            "range-test: signed-plans sends {} refused plans and two signed plans of account_lock {LOCKED} to {}",
            refused.len(),
            machine.name
        );

        let mut agent = Agent::connect(&socket, &machine.name).await?;
        probe(&mut agent, &machine.name).await?;
        let before = pending(machine, Arc::clone(&read_key)).await?;
        let first = snapshot(&mut agent, &machine.name).await?;
        let mut session = Session::connect(machine, Account::Write, write_key).await?;
        let mut result = signed_steps(
            &mut session,
            &mut agent,
            &mut record,
            machine,
            &read_key,
            &refused,
            &plan_id,
            &signed,
            &first,
        )
        .await;
        if result.is_ok() {
            result = cancel_steps(
                &mut session,
                &mut agent,
                &mut record,
                machine,
                &read_key,
                &cancelled,
                &cancelled_input,
            )
            .await;
        }
        session.disconnect().await;
        result?;
        let after = pending(machine, Arc::clone(&read_key)).await?;
        if after != before {
            return Err(format!(
                "{}: inspect pending was {:?} before the case and is {:?} after",
                machine.name,
                String::from_utf8_lossy(&before),
                String::from_utf8_lossy(&after)
            ));
        }
        Ok(Outcome::Done)
    }

    /// The last calls of `signed-plans`: `apply cancel` uses up a new signed plan with no change to
    /// the object, `inspect nonce` as `seawall-read` then prints `used`, and the `apply` of the
    /// same plan is refused as replayed.
    async fn cancel_steps(
        session: &mut Session,
        agent: &mut Agent,
        record: &mut CallRecord,
        machine: &Target,
        read_key: &Arc<PrivateKey>,
        block: &PlanBlock,
        signed: &[u8],
    ) -> Result<(), String> {
        let first = snapshot(agent, &machine.name).await?;
        let plan_id = &block.plan_id;
        for (role, call) in [("cancel", "cancel"), ("cancelled", "apply")] {
            let command = match call {
                "cancel" => cancel_command(LOCKED, plan_id),
                _ => apply_command(LOCKED, plan_id),
            };
            let out = session.call(&command, Some(signed)).await?;
            let now = snapshot(agent, &machine.name).await;
            let changed = now
                .as_ref()
                .ok()
                .map(|now| !first.state.differences(&now.state, true).is_empty());
            record.write(&call_line(
                plan_id,
                role,
                call,
                out.exit,
                &out.stdout,
                &out.stderr,
                changed,
            ))?;
            if call == "cancel" {
                check_done(out.exit, &out.stdout, &out.stderr)
            } else {
                check_refusal("refused: plan_replayed", out.exit, &out.stdout, &out.stderr)
            }
            .map_err(|e| format!("{}: {command:?}: {e}", session.what))?;
            compare(&machine.name, &format!("{command:?}"), &first, &now?, true)?;
            let fact = format!("inspect nonce {}", block.nonce);
            let value = inspect(machine, Arc::clone(read_key), &fact).await?;
            if value != b"used\n" {
                return Err(format!(
                    "{}: {fact} after {command:?} is {:?}, not used",
                    machine.name,
                    String::from_utf8_lossy(&value)
                ));
            }
        }
        println!("range-test: signed-plans: the cancelled plan is used and refused");
        Ok(())
    }

    /// How long the read of the apt jobs of one machine may take.
    const APT_JOBS_TIMEOUT: Duration = Duration::from_secs(15);

    /// One line per default machine of the chosen distributions with the state of its apt jobs,
    /// read through the admin channel after a failed case. A failed read gives its reason. A range of
    /// `up.sh --planted` has no such machine in its `scope.toml` and gives no line.
    pub async fn apt_jobs(ctx: &Ctx) -> Vec<String> {
        let started = load_scope(&ctx.scope_text).unwrap_or_default();
        let mut lines = Vec::new();
        for machine in ctx.of(&[Role::Default]) {
            if find(&started, &machine.name).is_err() {
                continue;
            }
            let read = tokio::time::timeout(APT_JOBS_TIMEOUT, unit_states(ctx, &machine.name))
                .await
                .unwrap_or_else(|_| {
                    Err(format!(
                        "no answer within {} seconds",
                        APT_JOBS_TIMEOUT.as_secs()
                    ))
                });
            lines.push(apt_jobs_line(&machine.name, &read));
        }
        lines
    }

    /// The output of `systemctl is-active` for each unit of [`APT_UNITS`]. Its exit code is not
    /// checked: it is not 0 for a unit that is not active.
    async fn unit_states(ctx: &Ctx, machine: &str) -> Result<[Vec<u8>; 2], String> {
        let socket = ctx.run.join(format!("{machine}.qga"));
        // The connect would try a missing socket again until the timeout.
        if !socket.exists() {
            return Err(format!("{} does not exist", socket.display()));
        }
        let mut agent = Agent::connect(&socket, machine).await?;
        let mut outputs = [Vec::new(), Vec::new()];
        for (unit, output) in APT_UNITS.iter().zip(&mut outputs) {
            *output = agent
                .exec("/usr/bin/systemctl", &["is-active", unit])
                .await?
                .stdout;
        }
        Ok(outputs)
    }

    /// Runs the cases of one step of [`super::steps`], and gives one result for each of them, in order. Both
    /// cases of a pair run to their end, also when the other one fails, so each one puts its machines back.
    pub async fn run_step(
        ctx: &mut Ctx,
        step: &[&'static str],
        args: &Args,
    ) -> Vec<Result<Outcome, String>> {
        if *step == super::BESIDE {
            let ctx = &*ctx;
            let (first, second) = tokio::join!(
                crate::setup::linux::setup(ctx),
                crate::feed_service::linux::feed_service(ctx, true)
            );
            return vec![first, second];
        }
        let mut results = Vec::new();
        for case in step {
            results.push(run_case(ctx, case, args).await);
        }
        results
    }

    /// Runs one case of the run.
    async fn run_case(ctx: &mut Ctx, case: &str, args: &Args) -> Result<Outcome, String> {
        use super::{
            check_service, expected as exp, feed_service, fixes, inspect, setup, shelf, validation,
            way_in,
        };
        match case {
            "build" => {
                let programs = xtask::programs::Programs::of(&args.cases);
                let bins = match &args.built {
                    Some(folder) => xtask::programs::Bins::of(folder).checked(programs)?,
                    None => xtask::programs::build(&ctx.places, &ctx.scratch.path, programs)?,
                };
                ctx.bins = Some(bins);
                Ok(Outcome::Done)
            }
            "full-check" => inspect::linux::full_check(ctx),
            "clean-target" => inspect::linux::clean_target(ctx),
            "host-key" => inspect::linux::host_key(ctx),
            "helper-checksum" => inspect::linux::helper_checksum(ctx).await,
            "helper-fails" => inspect::linux::helper_fails(ctx),
            "default-expected" => exp::linux::default_expected(ctx).await,
            "fix-closes" => fixes::linux::fix_closes(ctx).await,
            "reverse" => fixes::linux::reverse(ctx).await,
            "decline" => fixes::linux::decline(ctx).await,
            "health-fails" => fixes::linux::health_fails(ctx).await,
            "guard-reverse" => fixes::linux::guard_reverse(ctx).await,
            "firewall-persist" => fixes::linux::firewall_persist(ctx).await,
            "firewall-reads" => fixes::linux::firewall_reads(ctx).await,
            "firewall-reload-idle" => fixes::linux::firewall_reload(ctx, Reloads::Idle).await,
            "firewall-reload-busy" => fixes::linux::firewall_reload(ctx, Reloads::Busy).await,
            "firewall-load-tables" => fixes::linux::firewall_reload(ctx, Reloads::LoadTables).await,
            "state-kinds" => fixes::linux::state_kinds(ctx).await,
            "by-hand" => fixes::linux::by_hand(ctx).await,
            "way-in" => way_in::linux::way_in(ctx).await,
            "way-in-cut" => way_in::linux::way_in_cut(ctx).await,
            "way-in-old" => way_in::linux::way_in_old(ctx).await,
            "check-service" => check_service::linux::check_service(ctx).await,
            "refused-forced" => refused_forced(ctx).await,
            "validation" => validation::linux::validation(ctx).await,
            "signed-plans" => signed_plans(ctx, args.out.as_deref()).await,
            "hardware-keys-only" => hardware_keys_only(ctx).await,
            "copy-shelf" => shelf::linux::copy_shelf(ctx).await,
            "setup" => setup::linux::setup(ctx).await,
            "feed-service" => feed_service::linux::feed_service(ctx, false).await,
            "verify-chain" => verify_chain(ctx, args.export.as_deref()),
            other => Err(format!("no code for the case {other}")),
        }
    }

    /// The case `verify-chain`: `seawall evidence export` of each record of the run, then
    /// `scripts/verify_chain.py` on each export. With `export`, the checked export of the fix
    /// record is copied there.
    fn verify_chain(ctx: &mut Ctx, export: Option<&Path>) -> Result<Outcome, String> {
        use super::tools::{Record, seawall};
        use xtask::programs::copy_tree;
        ctx.stop();
        let bin = ctx.bins()?.seawall();
        for record in [Record::Inspect, Record::Fixes] {
            let folder = ctx.path(&format!("export-{}", record.file()));
            let record_path = ctx.path(record.file());
            let (folder_text, record_text) = (
                folder.to_string_lossy().into_owned(),
                record_path.to_string_lossy().into_owned(),
            );
            let out = seawall(
                &bin,
                &["evidence", "export", &folder_text, "--record", &record_text],
                None,
            )?;
            out.expect_exit(&[0])?;
            let script = ctx.places.tree.join("scripts/verify_chain.py");
            let checked = std::process::Command::new("python3")
                .arg(&script)
                .arg(&folder)
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|e| format!("cannot run python3: {e}"))?;
            if !checked.status.success() {
                let text = String::from_utf8_lossy(&checked.stdout).into_owned()
                    + &String::from_utf8_lossy(&checked.stderr);
                let last: Vec<&str> = text.lines().rev().take(5).collect();
                return Err(format!(
                    "scripts/verify_chain.py failed on the export of {}: {}",
                    record.file(),
                    last.into_iter().rev().collect::<Vec<_>>().join(" | ")
                ));
            }
            if record == Record::Fixes
                && let Some(export) = export
            {
                copy_tree(&folder, export, &[])
                    .map_err(|e| format!("the copy to {} failed: {e}", export.display()))?;
            }
        }
        Ok(Outcome::Done)
    }

    /// The calls of `signed-plans` as `seawall-write`, with the object read after each. The line
    /// of each call goes to `record` before the checks of the call, so a failed check keeps it.
    #[allow(clippy::too_many_arguments)]
    async fn signed_steps(
        session: &mut Session,
        agent: &mut Agent,
        record: &mut CallRecord,
        machine: &Target,
        read_key: &Arc<PrivateKey>,
        refused: &[super::RefusedPlan],
        plan_id: &str,
        signed: &[u8],
        first: &Snapshot,
    ) -> Result<(), String> {
        for plan in refused {
            let out = session.call(&plan.command, plan.input.as_deref()).await?;
            let now = snapshot(agent, &machine.name).await;
            let changed = now
                .as_ref()
                .ok()
                .map(|now| !first.state.differences(&now.state, true).is_empty());
            record.write(&call_line(
                &plan.plan_id,
                plan.reason,
                "apply",
                out.exit,
                &out.stdout,
                &out.stderr,
                changed,
            ))?;
            check_refusal(
                &format!("refused: {}", plan.reason),
                out.exit,
                &out.stdout,
                &out.stderr,
            )
            .map_err(|e| format!("{}: {:?}: {e}", session.what, plan.command))?;
            let now = now?;
            compare(
                &machine.name,
                &format!("the {} refusal", plan.reason),
                first,
                &now,
                true,
            )?;
            println!("range-test: signed-plans: {} refused", plan.reason);
        }

        // The signed plan applies, and its reverse restores the object. Once the apply is sent,
        // the reverse always runs, also when the apply or the read of the account fails, so that
        // the account is not left locked. The errors are reported after it, in that order.
        let apply = apply_command(LOCKED, plan_id);
        let sent = session.call(&apply, Some(signed)).await;
        let applied = sent.as_ref().map_err(String::clone).and_then(|out| {
            check_done(out.exit, &out.stdout, &out.stderr)
                .map_err(|e| format!("{}: {apply:?}: {e}", session.what))
        });
        let state = match applied {
            Ok(()) => Some(
                inspect(
                    machine,
                    Arc::clone(read_key),
                    &format!("inspect account_state {LOCKED}"),
                )
                .await,
            ),
            Err(_) => None,
        };
        // The line of the apply: `locked` read after it gives changed true, another state false.
        let mut written = match &sent {
            Ok(out) => {
                let changed = match &state {
                    Some(Ok(state)) => Some(state == b"locked\n"),
                    _ => None,
                };
                record.write(&call_line(
                    plan_id,
                    "signed",
                    "apply",
                    out.exit,
                    &out.stdout,
                    &out.stderr,
                    changed,
                ))
            }
            Err(_) => Ok(()),
        };
        let reverse = format!("reverse {plan_id}");
        let sent = session.call(&reverse, None).await;
        let after_reverse = match &sent {
            Ok(_) => Some(snapshot(agent, &machine.name).await),
            Err(_) => None,
        };
        // The line of the reverse: an object equal to the one before the apply gives changed
        // true, since it left the locked state.
        if let Ok(out) = &sent {
            let changed = match &after_reverse {
                Some(Ok(now)) => Some(first.state.differences(&now.state, false).is_empty()),
                _ => None,
            };
            let line = call_line(
                plan_id,
                "signed",
                "reverse",
                out.exit,
                &out.stdout,
                &out.stderr,
                changed,
            );
            written = written.and_then(|()| record.write(&line));
        }
        let reversed = sent.and_then(|out| {
            check_done(out.exit, &out.stdout, &out.stderr)
                .map_err(|e| format!("{}: {reverse:?}: {e}", session.what))
        });
        applied?;
        reversed?;
        written?;
        let state = state.expect("the account is read after a successful apply")?;
        if state != b"locked\n" {
            return Err(format!(
                "{}: account_state {LOCKED} after the signed apply is {:?}, not locked",
                machine.name,
                String::from_utf8_lossy(&state)
            ));
        }
        let reversed = after_reverse.expect("the object is read after a reverse that returned")?;
        compare(
            &machine.name,
            "the reverse of the signed plan",
            first,
            &reversed,
            false,
        )?;
        println!("range-test: signed-plans: the signed plan applied and reversed");

        // The same signed plan again, after its reverse.
        let out = session.call(&apply, Some(signed)).await?;
        let again = snapshot(agent, &machine.name).await;
        let changed = again
            .as_ref()
            .ok()
            .map(|again| !reversed.state.differences(&again.state, true).is_empty());
        record.write(&call_line(
            plan_id,
            "replayed",
            "apply",
            out.exit,
            &out.stdout,
            &out.stderr,
            changed,
        ))?;
        check_refusal("refused: plan_replayed", out.exit, &out.stdout, &out.stderr)
            .map_err(|e| format!("{}: {apply:?} again: {e}", session.what))?;
        let again = again?;
        compare(
            &machine.name,
            "the plan_replayed refusal",
            &reversed,
            &again,
            true,
        )?;
        println!("range-test: signed-plans: plan_replayed refused");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xtask::programs::Set;

    #[test]
    fn the_form_of_a_call() {
        let form = |args: &[&str]| form(&args.iter().map(ToString::to_string).collect::<Vec<_>>());
        assert_eq!(form(&[]), Form::Machines);
        assert_eq!(form(&["--run", "/r", "--case", "setup"]), Form::Machines);
        assert_eq!(form(&["--run", "--suite"]), Form::Machines);
        assert_eq!(form(&["--run", "/r", "--suite", "domain"]), Form::Domain);
        assert_eq!(
            form(&["--bless-expected", "--suite", "domain"]),
            Form::Domain
        );
        assert_eq!(form(&["--lookup-request", "/s"]), Form::LookupRequest);
        assert_eq!(form(&["--build", "/b"]), Form::Build);
        assert_eq!(form(&["--run", "/r", "--build", "/b"]), Form::Build);
        let socket = |args: &[&str]| {
            lookup_socket(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(socket(&["--lookup-request", "/s"]), Ok(PathBuf::from("/s")));
        for bad in [
            &["--lookup-request"][..],
            &["--lookup-request", "/s", "--run", "/r"],
            &["--run", "/r", "--lookup-request", "/s"],
        ] {
            assert!(socket(bad).is_err(), "{bad:?}");
        }
        // Neither flag of the other forms belongs to the machine suite.
        assert!(parse_args(&["--stage".to_string(), "lookup".to_string()]).is_err());
    }

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S";

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    /// A russh update that changes its default list fails here, so that the change is seen.
    #[test]
    fn the_key_exchanges_are_the_default_and_the_nist_curves() {
        let mut expected = russh::Preferred::DEFAULT.kex.to_vec();
        let after = expected
            .iter()
            .position(|k| *k == kex::CURVE25519_PRE_RFC_8731)
            .unwrap();
        expected.splice(
            after + 1..after + 1,
            [
                kex::ECDH_SHA2_NISTP256,
                kex::ECDH_SHA2_NISTP384,
                kex::ECDH_SHA2_NISTP521,
            ],
        );
        assert_eq!(KEX_ORDER, expected);
    }

    #[test]
    fn the_case_list_is_whole() {
        cases::check_counts();
    }

    #[test]
    fn arguments() {
        let ok = parse_args(&strings(&["--run", "/r"])).unwrap();
        assert_eq!(ok.run, PathBuf::from("/r"));
        assert_eq!(ok.cases, CASES.to_vec());
        assert_eq!(
            (ok.out, ok.export, ok.distributions, ok.bless),
            (None, None, None, false)
        );
        let ok = parse_args(&strings(&["--case", "refused-forced", "--run", "/r"])).unwrap();
        assert_eq!(ok.cases, vec!["refused-forced"]);
        let ok = parse_args(&strings(&["--run", "/r", "--case", "signed-plans"])).unwrap();
        assert_eq!(ok.cases, vec!["signed-plans"]);
        assert_eq!(ok.out, None);
        let ok = parse_args(&strings(&["--out", "/o", "--run", "/r"])).unwrap();
        assert_eq!(ok.out, Some(PathBuf::from("/o")));
        let ok = parse_args(&strings(&["--run", "/r", "--export", "/e"])).unwrap();
        assert_eq!(ok.export, Some(PathBuf::from("/e")));
        let ok = parse_args(&strings(&["--distribution", "ubuntu-24.04", "--run", "/r"])).unwrap();
        assert_eq!(ok.distributions, Some(vec![Distribution::Ubuntu2404]));
        let list = "debian-12,ubuntu-22.04";
        let ok = parse_args(&strings(&["--run", "/r", "--distribution", list])).unwrap();
        assert_eq!(
            ok.distributions,
            Some(vec![Distribution::Debian12, Distribution::Ubuntu2204])
        );
        let ok = parse_args(&strings(&["--run", "/r", "--distribution", "debian-13"])).unwrap();
        assert_eq!(ok.distributions, Some(vec![Distribution::Debian13]));
        let all = "--run /r --built /b --export /e --out /o";
        let ok = parse_args(&strings(&all.split(' ').collect::<Vec<_>>())).unwrap();
        assert_eq!(ok.cases, CASES);
        assert_eq!(ok.built, Some(PathBuf::from("/b")));
        let ok = parse_args(&strings(&[
            "--run", "/r", "--case", "host-key", "--built", "/b",
        ]));
        assert_eq!(ok.unwrap().cases, ["build", "host-key"]);
        // In the order of the program, whatever the order of the list is, with every other case named.
        let some = "--run /r --built /b --cases way-in,setup,build";
        let ok = parse_args(&strings(&some.split(' ').collect::<Vec<_>>())).unwrap();
        assert_eq!(ok.cases, ["build", "way-in", "setup"]);
        assert_eq!(ok.left.len(), CASES.len() - 3);
        assert!(ok.left.contains(&"verify-chain") && !ok.left.contains(&"way-in"));
        let ok = parse_args(&strings(&["--run", "/r", "--bless-expected"])).unwrap();
        assert!(ok.bless);
        assert_eq!(ok.cases, vec!["build"]);
        let ok = parse_args(&strings(&[
            "--bless-expected",
            "--run",
            "/r",
            "--distribution",
            "debian-13",
        ]))
        .unwrap();
        assert!(ok.bless);
        assert_eq!(ok.distributions, Some(vec![Distribution::Debian13]));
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
            &["--run", "/r", "--out"][..],
            &["--run", "/r", "--out", "/o", "--out", "/p"][..],
            &["/r"][..],
            &["--run", "/r", "--export"][..],
            &["--run", "/r", "--export", "/e", "--export", "/f"][..],
            &["--run", "/r", "--distribution"][..],
            &["--run", "/r", "--distribution", "ubuntu-26.04"][..],
            &["--run", "/r", "--distribution", "debian 13"][..],
            &["--run", "/r", "--distribution", ""][..],
            &["--run", "/r", "--distribution", "debian-13,"][..],
            &["--run", "/r", "--distribution", "debian-13,debian-13"][..],
            &[
                "--run",
                "/r",
                "--distribution",
                "debian-13",
                "--distribution",
                "debian-13",
            ][..],
            &["--run", "/r", "--bless-expected", "--bless-expected"][..],
            &["--run", "/r", "--bless-expected", "--case", "build"][..],
            &["--run", "/r", "--bless-expected", "--export", "/e"][..],
            &["--run", "/r", "--bless-expected", "--out", "/o"][..],
            &["--run", "/r", "--case", "verify-chain"][..],
            &["--run", "/r", "--export", "/e", "--case", "build"][..],
            &["--run", "/r", "--group", "checks"][..],
            &["--run", "/r", "--cases", "by-hand", "--export", "/e"][..],
            &["--run", "/r", "--cases", "by-hand", "--built", "/b"][..],
            &["--run", "/r", "--built", "/b", "--bless-expected"][..],
            &["--run", "/r", "--cases", ""][..],
            &["--run", "/r", "--cases", "build,other"][..],
            &["--run", "/r", "--cases", "build,build"][..],
            &["--run", "/r", "--cases", "build,copy-shelf"][..],
            &["--run", "/r", "--cases", "build", "--case", "build"][..],
            &["--run", "/r", "--cases", "build", "--bless-expected"][..],
            &["--run", "/r", "--cases", "build", "--export", "/e"][..],
            // A list without what a case needs, what follows it or what it reads.
            &["--run", "/r", "--cases", "setup"][..],
            &["--run", "/r", "--cases", "build,fix-closes"][..],
            &["--run", "/r", "--cases", "build,verify-chain"][..],
            &["--run", "/r", "--built", "/b", "--case", "refused-forced"][..],
        ] {
            assert!(parse_args(&strings(bad)).is_err(), "{bad:?}");
        }
    }

    /// The rows of a table of `scripts/check-integration.sh`, each as its words.
    fn script_table(name: &str) -> Vec<Vec<&'static str>> {
        let script = include_str!("../../../scripts/check-integration.sh");
        let (_, table) = script.split_once(&format!("\n{name}='")).unwrap();
        let (table, _) = table.split_once('\'').unwrap();
        table.lines().map(|l| l.split(' ').collect()).collect()
    }

    /// One function of the program, as its text says.
    struct Function {
        file: String,
        name: String,
        takes_ctx: bool,
        /// The calls of its body as `<name>(`, and `Role::<name>` and `ctx.machines` where they stand there.
        uses: Vec<String>,
    }

    /// The functions of the files of `src/`, without the tests. A function ends at the brace with its own indentation.
    fn functions() -> Vec<Function> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let text = text.split("\nmod tests {").next().unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let Some((before, after)) = line.split_once("fn ") else {
                    continue;
                };
                let known = ["pub", "pub(crate)", "pub(super)", "async", "const"];
                if !before.split_whitespace().all(|w| known.contains(&w)) {
                    continue;
                }
                let name: String = after.chars().take_while(|c| is_word(*c)).collect();
                let indent = &line[..line.len() - line.trim_start().len()];
                let end = format!("{indent}}}");
                let body: Vec<&str> = lines[i..]
                    .iter()
                    .take_while(|l| **l != end)
                    .copied()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .collect();
                let head = body.iter().position(|l| l.ends_with('{')).unwrap_or(0);
                found.push(Function {
                    file: path.file_stem().unwrap().to_str().unwrap().to_owned(),
                    name,
                    takes_ctx: body[..=head].iter().any(|l| l.contains("ctx: &")),
                    uses: body
                        .join("\n")
                        .split_inclusive(|c: char| !is_word(c) && c != ':' && c != '.')
                        .flat_map(uses_of)
                        .collect(),
                });
            }
        }
        found
    }

    fn is_word(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    /// What a path such as `Role::Planted`, `super::planted(` or `ctx.machines` says, with the character after it.
    fn uses_of(path: &str) -> Vec<String> {
        let mut uses = Vec::new();
        let called = path.strip_suffix('(').or(path.strip_suffix("::<"));
        if let Some(name) = called.and_then(|c| c.rsplit([':', '.']).next()) {
            uses.push(format!("{name}("));
        }
        if let Some((_, role)) = path.split_once("Role::") {
            uses.push(format!("Role::{}", role.trim_end_matches(|c| !is_word(c))));
        }
        if path.contains("ctx.machines") {
            uses.push("ctx.machines".to_owned());
        }
        uses
    }

    /// Whether the case uses planted machines and no other, so that it can run on a range of `range/up.sh --planted`.
    /// The answer comes from the text of its function and of those that it reaches: each one that it calls, when it
    /// is in the same file or takes the `Ctx`, which alone knows the machines. A function that reads `ctx.machines`
    /// counts as one that uses every machine.
    fn planted_only(case: &str, functions: &[Function]) -> bool {
        let arm = format!("\n            \"{case}\" => ");
        let (_, call) = include_str!("main.rs").split_once(&arm).unwrap();
        let (path, _) = call.split_once('(').unwrap();
        let name = path.rsplit("::").next().unwrap();
        let mut reached: Vec<&Function> = functions
            .iter()
            .filter(|f| f.name == name && f.takes_ctx)
            .collect();
        assert_eq!(
            reached.len(),
            1,
            "{case}: the functions with the name {name}"
        );
        let mut next = 0;
        while let Some(from) = reached.get(next).copied() {
            next += 1;
            for f in functions {
                if (f.takes_ctx || f.file == from.file)
                    && from.uses.contains(&format!("{}(", f.name))
                    && !reached.iter().any(|r| std::ptr::eq(*r, f))
                {
                    reached.push(f);
                }
            }
        }
        let uses = |what: &str| reached.iter().any(|f| f.uses.iter().any(|u| u == what));
        uses("Role::Planted")
            && !["Role::Default", "Role::Clean", "ctx.machines"]
                .into_iter()
                .any(uses)
    }

    /// Fault: a case loses a check that it makes beside its own. The cases are Linux only, so this reads their text.
    #[test]
    fn a_case_makes_the_checks_that_it_holds() {
        let functions = functions();
        for (file, name, call) in [
            ("inspect", "full_check", "judge_full_check("),
            ("expected", "default_expected", "with_calls("),
            ("expected", "default_expected", "made_one_call("),
            ("expected", "made_one_call", "connections("),
            ("expected", "made_one_call", "one_call("),
            ("expected", "made_one_call", "call_is_logged("),
            ("fixes", "fix_closes", "takes("),
            ("fixes", "fix_closes", "timed_check("),
            ("fixes", "fix_closes", "is_over("),
            ("expected", "timed_check", "count_calls("),
            ("expected", "timed_check", "time("),
        ] {
            // The first line of a function has its own name, which is no call.
            assert_ne!(call.trim_end_matches('('), name);
            let mut of_case = functions
                .iter()
                .filter(|f| f.file == file && f.name == name);
            let made = of_case.any(|f| f.uses.iter().any(|u| u == call));
            assert!(made, "{file}: {name} makes no call of {call}");
        }
    }

    /// Every case that a run without `--case` runs, sorted.
    fn every_case() -> Vec<&'static str> {
        let mut cases: Vec<&str> = CASES
            .into_iter()
            .filter(|c| left_out(c, None).is_none())
            .collect();
        cases.sort_unstable();
        cases
    }

    /// Faults: a new case is in no leg or in two, so that a run of everything leaves it out or runs it twice. A leg
    /// lacks a case that one of its cases needs. A leg without `build` has a case that uses a program, or a leg with
    /// it has none. A leg that starts the planted machines only has a case that uses another one. Only `build` is in
    /// several legs, because each of these legs needs the programs.
    #[test]
    fn every_case_is_in_one_leg() {
        let functions = functions();
        for case in [
            "full-check",
            "default-expected",
            "way-in",
            "check-service",
            "feed-service",
            "verify-chain",
        ] {
            assert!(!planted_only(case, &functions), "{case}");
        }
        let mut seen: Vec<&str> = Vec::new();
        for row in script_table("range_legs") {
            let (leg, machines, cases) = (row[0], row[1], &row[2..]);
            // The list as the leg passes it, in the order of the program.
            assert_eq!(chosen(&cases.join(",")).as_deref(), Ok(cases), "{leg}");
            let uses = |c: &&str| needs(c).contains(&"build");
            assert_eq!(cases.contains(&"build"), cases.iter().any(uses), "{leg}");
            match machines {
                "every" => {}
                "planted" => {
                    for case in cases {
                        assert!(planted_only(case, &functions), "{leg} {case}");
                    }
                }
                other => panic!("{leg}: {other} is not every or planted"),
            }
            seen.extend(cases.iter().filter(|c| **c != "build"));
        }
        seen.push("build");
        seen.sort_unstable();
        assert_eq!(seen, every_case());
    }

    /// Faults: the job `programs` leaves out a set that a leg uses, so the leg fails, or builds one that no case uses.
    #[test]
    fn each_leg_takes_the_programs_of_its_cases() {
        let table = script_table("range_programs");
        let names: Vec<&str> = table.iter().map(|row| row[0]).collect();
        assert_eq!(names, Set::ALL.map(Set::name));
        let sets_of = |cases: &[&str]| -> Vec<&str> {
            let used = |row: &&Vec<&str>| row.len() == 1 || row.iter().any(|c| cases.contains(c));
            table.iter().filter(used).map(|row| row[0]).collect()
        };
        for case in every_case() {
            let programs = Programs::of(&["build", case]);
            let mut want = vec!["runner"];
            if needs(case).contains(&"build") {
                if programs.host {
                    want.push("host");
                }
                if programs.setup || programs.feed {
                    want.push("machines");
                }
            }
            assert_eq!(sets_of(&[case]), want, "{case}");
        }
        // The leg that runs only the case build checks every program, as the plan gives it every set.
        assert_eq!(Programs::of(&CASES), Programs::of(&[]));
    }

    /// Faults: a new case is in no part, so that a pull request leaves it out without a word, or the cases of a part
    /// need one that the part, or the case `build`, does not have. The cases of a part stand in the order of the
    /// program, so that the table reads as the run goes.
    #[test]
    fn every_case_is_in_one_part() {
        let mut seen: Vec<&str> = Vec::new();
        for row in script_table("range_parts") {
            let (part, cases) = (row[0], &row[1..]);
            if cases.is_empty() {
                assert!(["aarch64", "domain"].contains(&part), "{part} has no case");
                continue;
            }
            seen.extend(cases);
            let mut list = cases.to_vec();
            if !["build", "restarts"].contains(&part) {
                list.insert(0, "build");
            }
            assert_eq!(chosen(&list.join(",")), Ok(list), "{part}");
        }
        seen.sort_unstable();
        assert_eq!(seen, every_case());
    }

    /// Faults: the steps lose a case, run one twice or in another order, or put two cases side by side that
    /// share a machine.
    #[test]
    fn the_steps_run_every_case_once() {
        let mut lists: Vec<Vec<&'static str>> = script_table("range_legs")
            .into_iter()
            .map(|row| row[2..].to_vec())
            .collect();
        let pairs = |cases: &[&'static str]| steps(cases, true).contains(&BESIDE.to_vec());
        assert_eq!(lists.iter().filter(|cases| pairs(cases)).count(), 1);
        lists.extend([CASES.to_vec(), vec!["setup"], vec!["feed-service"], vec![]]);
        for cases in lists {
            assert_eq!(steps(&cases, true).concat(), cases);
            for step in steps(&cases, true) {
                assert!(step.len() == 1 || step == BESIDE, "{step:?}");
            }
        }
        assert!(pairs(&CASES) && pairs(&["build", "setup", "feed-service"]));
        assert!(!pairs(&["setup", "verify-chain", "feed-service"]));
        assert!(!pairs(&["feed-service", "setup"]));
        // Each of the two takes its machines by one role.
        let roles = |text: &str| {
            let (text, _) = text.split_once("#[cfg(test)]").unwrap();
            [
                "Role::Default",
                "Role::Clean",
                "Role::Planted",
                "planted(ctx)",
            ]
            .map(|role| text.contains(role))
        };
        assert_eq!(roles(include_str!("setup.rs")), [false, false, false, true]);
        assert_eq!(
            roles(include_str!("feed_service.rs")),
            [false, true, false, false]
        );
    }

    /// Fault: the daily run or the run before a release, which give no list of cases, run two cases at the same
    /// time.
    #[test]
    fn only_a_run_with_a_list_has_two_cases_at_once() {
        let steps_of = |words: &str| {
            let words: Vec<&str> = words.split(' ').collect();
            let args = parse_args(&strings(&words)).unwrap();
            steps(&args.cases, args.divided)
        };
        let every = steps_of("--run /r --built /b --export /e --out /o --distribution debian-13");
        assert_eq!(every, CASES.map(|case| vec![case]));
        for alone in ["--run /r --case setup", "--run /r --case feed-service"] {
            assert!(steps_of(alone).iter().all(|step| step.len() == 1));
        }
        let some = steps_of("--run /r --cases build,way-in,setup,feed-service");
        assert_eq!(some, [&["build"][..], &["way-in"], &BESIDE]);
    }

    /// Faults: a failure of one of two cases side by side gets the name of the other one, hides it, or passes.
    #[test]
    fn a_failure_keeps_the_name_of_its_case() {
        let done = || Ok(tools::Outcome::Done);
        let failed = |e: &str| Err(e.to_string());
        let named = |case, e: &str| Some((case, e.to_string()));
        for (results, lines, want) in [
            (
                vec![done(), done()],
                vec!["ok setup", "ok feed-service"],
                None,
            ),
            (
                vec![failed("a"), done()],
                vec!["ok feed-service"],
                named("setup", "a"),
            ),
            (
                vec![done(), failed("b")],
                vec!["ok setup"],
                named("feed-service", "b"),
            ),
            (
                vec![failed("a"), failed("b")],
                vec!["FAIL feed-service: b"],
                named("setup", "a"),
            ),
            (
                vec![done()],
                vec!["ok setup"],
                named(
                    "setup",
                    "1 results for the cases [\"setup\", \"feed-service\"]",
                ),
            ),
        ] {
            let (got, failure) = verdicts(&BESIDE, results);
            assert_eq!(got, lines);
            assert_eq!(failure, want);
        }
        let skipped = vec![Ok(tools::Outcome::Skip("no machine".to_string()))];
        let want = (vec!["skip helper-fails: no machine".to_string()], None);
        assert_eq!(verdicts(&["helper-fails"], skipped), want);
    }

    #[test]
    fn a_build_takes_a_new_folder_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("range-test-build-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let folder = dir.to_string_lossy().into_owned();
        assert_eq!(
            build_folder(&strings(&["--build", &folder])),
            Ok((dir.clone(), Programs::of(&[])))
        );
        assert_eq!(
            build_folder(&strings(&["--build", &folder, "--cases", "build,setup"])),
            Ok((dir.clone(), Programs::of(&["build", "setup"])))
        );
        for bad in [
            &["--build"][..],
            &["--build", &folder, "--run", "/r"],
            &["--build", &folder, "--cases"],
            &["--build", &folder, "--cases", "setup"],
            &["--run", "/r", "--build", &folder],
        ] {
            assert!(build_folder(&strings(bad)).is_err(), "{bad:?}");
        }
        std::fs::create_dir(&dir).unwrap();
        assert!(build_folder(&strings(&["--build", &folder])).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The order of a run, and what `--case` runs before a case.
    #[test]
    fn the_case_order_and_the_needs() {
        assert_eq!(
            CASES,
            [
                "build",
                "full-check",
                "clean-target",
                "host-key",
                "helper-checksum",
                "helper-fails",
                "default-expected",
                "fix-closes",
                "reverse",
                "decline",
                "health-fails",
                "guard-reverse",
                "firewall-persist",
                "firewall-reads",
                "firewall-reload-idle",
                "firewall-reload-busy",
                "firewall-load-tables",
                "state-kinds",
                "by-hand",
                "way-in",
                "way-in-cut",
                "way-in-old",
                "check-service",
                "refused-forced",
                "signed-plans",
                "hardware-keys-only",
                "copy-shelf",
                "setup",
                "feed-service",
                "verify-chain",
            ]
        );
        let cases_of = |case: &str| {
            parse_args(&strings(&["--run", "/r", "--case", case]))
                .unwrap()
                .cases
        };
        assert_eq!(cases_of("build"), ["build"]);
        assert_eq!(cases_of("copy-shelf"), ["build", "copy-shelf"]);
        assert_eq!(cases_of("setup"), ["build", "setup"]);
        assert_eq!(cases_of("feed-service"), ["build", "feed-service"]);
        // A run of every case leaves only `copy-shelf` out.
        let out = |words: &[&str]| {
            let args = parse_args(&strings(words)).unwrap();
            let mut cases = args.cases;
            cases.retain(|c| left_out(c, args.named).is_some());
            cases
        };
        assert_eq!(out(&["--run", "/r"]), ["copy-shelf"]);
        assert!(out(&["--run", "/r", "--case", "copy-shelf"]).is_empty());
        for case in GATEWAY_CASES {
            if !["fix-closes", "reverse"].contains(&case) {
                assert_eq!(cases_of(case), ["build", case], "{case}");
            }
        }
        assert_eq!(cases_of("validation"), ["build", "validation"]);
        // A passing run of `--case fix-closes` leaves no fix applied.
        assert_eq!(cases_of("fix-closes"), ["build", "fix-closes", "reverse"]);
        assert_eq!(cases_of("reverse"), ["build", "fix-closes", "reverse"]);
        for case in [
            "guard-reverse",
            "firewall-persist",
            "firewall-reads",
            "firewall-reload-idle",
            "firewall-reload-busy",
            "firewall-load-tables",
            "state-kinds",
            "by-hand",
            "way-in",
            "way-in-cut",
            "way-in-old",
            "check-service",
            "refused-forced",
            "signed-plans",
            "hardware-keys-only",
        ] {
            assert_eq!(cases_of(case), [case]);
        }
        // Each case that a case needs comes before it in a run of every case.
        for case in CASES {
            let at = CASES.iter().position(|c| *c == case).unwrap();
            for need in needs(case) {
                assert!(
                    CASES.iter().position(|c| c == need).unwrap() < at,
                    "{case} {need}"
                );
            }
        }
        // `signed-plans` needs `guest` unlocked, which the fix cases leave so.
        let at = |name: &str| CASES.iter().position(|c| *c == name).unwrap();
        assert!(at("health-fails") < at("signed-plans") && at("reverse") < at("signed-plans"));
        // `full-check` and `helper-fails` need the planted machines as provisioned, before a fix case.
        assert!(at("full-check") < at("fix-closes") && at("helper-fails") < at("fix-closes"));
    }

    #[test]
    fn an_existing_export_folder_is_refused() {
        let dir = std::env::temp_dir().join(format!("range-test-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in RUN_FILES {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        let run = dir.to_string_lossy().into_owned();
        let export = dir.join("export");
        let export_text = export.to_string_lossy().into_owned();
        let args = parse_args(&strings(&["--run", &run, "--export", &export_text])).unwrap();
        assert!(check_folders(&args).is_ok());
        std::fs::create_dir(&export).unwrap();
        assert!(check_folders(&args).unwrap_err().contains("exists"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_export_folder_needs_a_parent() {
        let dir = std::env::temp_dir().join(format!("range-test-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in RUN_FILES {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        let run = dir.to_string_lossy().into_owned();
        let check = |export: &str| {
            check_folders(&parse_args(&strings(&["--run", &run, "--export", export])).unwrap())
        };
        assert!(check(&format!("{run}/export")).is_ok());
        assert!(check("range-test-export-of-one-part").is_ok());
        // A missing parent, and a parent that is a file.
        for parent in [format!("{run}/missing"), format!("{run}/scope.toml")] {
            let err = check(&format!("{parent}/export")).unwrap_err();
            assert!(err.contains(&parent), "{err}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_line_on_the_apt_jobs() {
        assert_eq!(
            apt_jobs_line(
                "debian-default",
                &Ok([b"activating\n".to_vec(), b"active\n".to_vec()])
            ),
            "range-test: debian-default: apt-daily-upgrade.service is activating, unattended-upgrades.service is active"
        );
        assert_eq!(
            apt_jobs_line("debian-default", &Ok([b"inactive\n".to_vec(), Vec::new()])),
            "range-test: debian-default: apt-daily-upgrade.service is inactive, unattended-upgrades.service is unknown"
        );
        assert_eq!(
            apt_jobs_line(
                "ubuntu-default",
                &Err("no answer within 15 seconds".to_string())
            ),
            "range-test: ubuntu-default: cannot read the state of the apt jobs: no answer within 15 seconds"
        );
    }

    #[test]
    fn a_run_folder_needs_its_files() {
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
        std::fs::remove_dir(dir.join("write_key")).unwrap();
        std::fs::write(dir.join("write_key"), "x").unwrap();
        std::fs::remove_file(dir.join("approver_ed25519")).unwrap();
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
        assert_eq!(sent.len() + not_sent, cases::refused().len());
    }

    #[test]
    fn the_reason_of_the_front() {
        let reason = |words: &[&str]| front_reason(&strings(words), "the reason of the tests");
        assert_eq!(reason(&["load-tables", "x"]), "unknown mode");
        assert_eq!(reason(&["load-ruleset"]), "unknown mode");
        assert_eq!(reason(&["apply", "load-tables"]), "the reason of the tests");
        assert_eq!(reason(&[]), "the reason of the tests");
    }

    #[test]
    fn who_gets_every_refused_case() {
        let (sent, _) = sent_cases();
        for (role, all, want) in [
            (Role::Planted, false, sent.len()),
            (Role::Clean, false, 1),
            (Role::Default, false, 1),
            (Role::Clean, true, sent.len()),
            (Role::Default, true, sent.len()),
        ] {
            assert_eq!(cases_for(&sent, role, all).len(), want, "{role:?} {all}");
        }
    }

    #[test]
    fn the_refusal_checks() {
        let r = "unknown mode";
        let err = b"seawall-helper: unknown mode\n";
        assert!(check_refusal(r, Some(64), b"", err).is_ok());
        assert!(check_refusal(r, Some(1), b"", err).is_err());
        assert!(check_refusal(r, None, b"", err).is_err());
        assert!(check_refusal(r, Some(64), b"x", err).is_err());
        assert!(check_refusal("no mode", Some(64), b"", err).is_err());
        assert!(check_refusal(r, Some(64), b"", b"seawall-helper: unknown mode").is_err());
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

    /// The approver key of the tests, from a fixed seed.
    fn approver() -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))
    }

    fn target(name: &str, key: &PublicKey) -> Target {
        Target {
            name: name.to_string(),
            host: "127.0.0.1".to_string(),
            port: 2201,
            host_key: key.clone(),
        }
    }

    /// An approvers file of the targets' form that enrolls the key as `range-approver`.
    fn approvers_for(key: &PrivateKey) -> Vec<protocol::parse::approvers::Approver> {
        let line = key.public_key().to_openssh().unwrap();
        let text = format!("range-approver {line} range-approver\n");
        protocol::parse::approvers::parse(text.as_bytes())
            .unwrap()
            .keys
    }

    /// The block and the signature of a signed input, after a check of its form: the block,
    /// the armor, one line feed at the end, and no `signature` line.
    fn split_input(input: &[u8]) -> (PlanBlock, Vec<u8>, String) {
        let text = std::str::from_utf8(input).unwrap();
        let end = text
            .match_indices('\n')
            .nth(protocol::plan_block::LINES - 1)
            .unwrap()
            .0
            + 1;
        let (block, signature) = text.split_at(end);
        assert!(
            signature.starts_with("-----BEGIN SSH SIGNATURE-----\n"),
            "{signature}"
        );
        assert!(
            signature.ends_with("\n-----END SSH SIGNATURE-----\n"),
            "{signature}"
        );
        assert!(!signature.ends_with("\n\n"));
        assert!(!text.lines().any(|l| l.starts_with("signature ")));
        (
            PlanBlock::parse(block.as_bytes()).unwrap(),
            block.as_bytes().to_vec(),
            signature.to_string(),
        )
    }

    #[test]
    fn the_host_key_fingerprint_is_the_protocols() {
        let key = PublicKey::from_openssh(KEY_A).unwrap();
        assert_eq!(
            Some(host_key_fingerprint(&key)),
            protocol::sshsig::fingerprint_of_public_key_line(KEY_A)
        );
    }

    #[test]
    fn a_signed_input_has_the_executors_form_and_verifies() {
        let key = approver();
        let host = PublicKey::from_openssh(KEY_A).unwrap();
        let block = account_lock_block(
            "debian-planted",
            host_key_fingerprint(&host),
            "signed-0123456789abcdef",
            LOCKED,
            1_766_136_600,
        );
        let input = signed_input(&block, &key).unwrap();
        let (parsed, bytes, signature) = split_input(&input);
        assert_eq!(parsed, block);
        assert_eq!(bytes, block.to_bytes().unwrap());
        assert_eq!(parsed.step, StepType::AccountLock);
        assert_eq!(parsed.args, vec!["guest".to_string()]);
        assert_eq!(parsed.guard, None);
        assert!(parsed.nonce.len() == 32 && parsed.nonce.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(!parsed.nonce.bytes().any(|c| c.is_ascii_uppercase()));
        let id = protocol::sshsig::verify(&bytes, &signature, &approvers_for(&key)).unwrap();
        assert_eq!(id.as_str(), "range-approver");
        assert_eq!(
            protocol::sshsig::verify(&bytes, &signature, &approvers_for(&unknown_key())),
            Err(protocol::sshsig::SigError::KeyUnknown)
        );
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        assert_eq!(
            protocol::sshsig::verify(&changed, &signature, &approvers_for(&key)),
            Err(protocol::sshsig::SigError::SignatureInvalid)
        );
    }

    #[test]
    fn the_emulated_hardware_key_passes_where_only_hardware_keys_do() {
        let host = PublicKey::from_openssh(KEY_A).unwrap();
        let plan_id = "signed-0123456789abcdef";
        let block = account_lock_block(
            "debian-planted",
            host_key_fingerprint(&host),
            plan_id,
            LOCKED,
            1_766_136_600,
        );
        let input = signed_input_with(&block, hardware_signature).unwrap();
        let (_, bytes, signature) = split_input(&input);
        let text = hardware_approvers().unwrap();
        let file = protocol::parse::approvers::parse(text.as_bytes()).unwrap();
        assert!(file.hardware_keys_only);
        let id = protocol::sshsig::verify(&bytes, &signature, &file.keys).unwrap();
        assert_eq!(id.as_str(), HARDWARE_ID);
        assert_eq!(
            format!(
                "{}\n",
                protocol::parse::approvers::approver_keys_value(&file)
            ),
            hardware_fact()
        );
        // The range's file key: unknown there, and its line makes the file invalid.
        let input = signed_input(&block, &approver()).unwrap();
        let (_, bytes, signature) = split_input(&input);
        assert_eq!(
            protocol::sshsig::verify(&bytes, &signature, &file.keys),
            Err(protocol::sshsig::SigError::KeyUnknown)
        );
        let line = approver().public_key().to_openssh().unwrap();
        let both = format!("{text}range-approver {line} range-approver\n");
        assert_eq!(
            protocol::parse::approvers::parse(both.as_bytes()),
            Err(protocol::parse::approvers::ApproversError::FileKey)
        );
    }

    #[test]
    fn a_failed_put_back_is_reported_with_the_first_error() {
        let err = |text: &str| Err::<(), String>(text.to_string());
        assert_eq!(with_put_back(Ok(()), Ok(())), Ok(()));
        assert_eq!(with_put_back(err("a"), Ok(())), err("a"));
        assert_eq!(with_put_back(Ok(()), err("b")), err("b"));
        let both = with_put_back(err("a"), err("b")).unwrap_err();
        assert!(both.starts_with("a; ") && both.ends_with(": b"), "{both}");
    }

    #[test]
    fn the_refused_plans() {
        let key = approver();
        let own = PublicKey::from_openssh(KEY_A).unwrap();
        let other_key = unknown_key().public_key().clone();
        let machine = target("debian-planted", &own);
        let other = target("debian-clean", &other_key);
        let now = 1_766_136_600;
        let plans = refused_plans(&machine, &other, &key, now).unwrap();
        let reasons: Vec<&str> = plans.iter().map(|p| p.reason).collect();
        assert_eq!(
            reasons,
            [
                "signature_missing",
                "plan_mismatch",
                "plan_expired",
                "key_unknown",
                "host_key_mismatch"
            ]
        );
        let mut plan_ids = Vec::new();
        let mut nonces = Vec::new();
        for plan in &plans {
            let words: Vec<&str> = plan.command.split(' ').collect();
            let [apply, step, account, plan_id] = words.as_slice() else {
                panic!("{}", plan.command);
            };
            assert_eq!((*apply, *step), ("apply", "account_lock"));
            assert!(protocol::args::valid_plan_id(plan_id), "{plan_id}");
            plan_ids.push(plan_id.to_string());
            let Some(input) = &plan.input else {
                assert_eq!(plan.reason, "signature_missing");
                assert_eq!(*account, LOCKED);
                continue;
            };
            let (block, bytes, signature) = split_input(input);
            nonces.push(block.nonce.clone());
            assert_eq!(block.plan_id, *plan_id);
            assert_eq!(block.target, "debian-planted");
            assert_eq!(block.args, vec![LOCKED.to_string()]);
            let verified = protocol::sshsig::verify(&bytes, &signature, &approvers_for(&key));
            let own_fingerprint = host_key_fingerprint(&own);
            match plan.reason {
                "plan_mismatch" => {
                    assert_eq!(*account, OTHER_ACCOUNT);
                    assert!(protocol::tables::ACCOUNTS.contains(&OTHER_ACCOUNT));
                    assert!(!protocol::tables::NEVER_LOCKED.contains(&OTHER_ACCOUNT));
                    assert!(verified.is_ok());
                    assert_eq!(block.host_key, own_fingerprint);
                    assert_eq!(block.not_after, now + VALID_FOR);
                }
                "plan_expired" => {
                    assert_eq!(*account, LOCKED);
                    assert!(verified.is_ok());
                    assert_eq!(block.host_key, own_fingerprint);
                    assert_eq!(block.not_after, now - EXPIRED_AGO);
                }
                "key_unknown" => {
                    assert_eq!(*account, LOCKED);
                    assert_eq!(verified, Err(protocol::sshsig::SigError::KeyUnknown));
                    assert_eq!(block.host_key, own_fingerprint);
                    assert_eq!(block.not_after, now + VALID_FOR);
                }
                "host_key_mismatch" => {
                    assert_eq!(*account, LOCKED);
                    assert!(verified.is_ok());
                    assert_eq!(block.host_key, host_key_fingerprint(&other_key));
                    assert_ne!(block.host_key, own_fingerprint);
                    assert_eq!(block.not_after, now + VALID_FOR);
                }
                other => panic!("{other}"),
            }
        }
        plan_ids.sort();
        plan_ids.dedup();
        assert_eq!(plan_ids.len(), plans.len());
        nonces.sort();
        nonces.dedup();
        assert_eq!(nonces.len(), plans.len() - 1);
    }

    #[test]
    fn a_signed_refusal_is_the_helpers_line() {
        let ok = b"seawall-helper: refused: plan_expired\n";
        assert!(check_refusal("refused: plan_expired", Some(64), b"", ok).is_ok());
        assert!(check_refusal("refused: plan_replayed", Some(64), b"", ok).is_err());
        assert!(check_refusal("refused: plan_expired", Some(1), b"", ok).is_err());
        assert!(check_done(Some(0), b"", b"").is_ok());
        assert!(check_done(Some(0), b"x", b"").is_err());
        assert!(check_done(Some(0), b"", b"warning\n").is_err());
        assert!(check_done(Some(1), b"", b"seawall-helper: x\n").is_err());
        assert!(check_done(None, b"", b"").is_err());
    }

    /// The calls of the case in the order of a CI run: five refused plans, the signed apply, its
    /// reverse, the replayed apply, the cancel and the apply of the cancelled plan, with the plan
    /// ids of the fixture.
    fn fixture_lines() -> Vec<String> {
        let id = |n: u32| format!("signed-{n:016}");
        let refused = |reason: &str| format!("seawall-helper: refused: {reason}\n");
        let mut lines = Vec::new();
        for (n, reason) in [
            "signature_missing",
            "plan_mismatch",
            "plan_expired",
            "key_unknown",
            "host_key_mismatch",
        ]
        .into_iter()
        .enumerate()
        {
            let stderr = refused(reason);
            lines.push(call_line(
                &id(n as u32 + 1),
                reason,
                "apply",
                Some(64),
                b"",
                stderr.as_bytes(),
                Some(false),
            ));
        }
        lines.push(call_line(
            &id(6),
            "signed",
            "apply",
            Some(0),
            b"",
            b"",
            Some(true),
        ));
        lines.push(call_line(
            &id(6),
            "signed",
            "reverse",
            Some(0),
            b"",
            b"",
            Some(true),
        ));
        let stderr = refused("plan_replayed");
        lines.push(call_line(
            &id(6),
            "replayed",
            "apply",
            Some(64),
            b"",
            stderr.as_bytes(),
            Some(false),
        ));
        lines.push(call_line(
            &id(7),
            "cancel",
            "cancel",
            Some(0),
            b"",
            b"",
            Some(false),
        ));
        lines.push(call_line(
            &id(7),
            "cancelled",
            "apply",
            Some(64),
            b"",
            stderr.as_bytes(),
            Some(false),
        ));
        lines
    }

    #[test]
    fn the_call_lines_are_the_fixture_of_record_trace() {
        let fixture = include_str!("../../record-trace/tests/fixtures/signed-plans.jsonl");
        assert_eq!(fixture_lines().join("\n") + "\n", fixture);
    }

    #[test]
    fn a_call_line_holds_no_output_but_its_standard_error() {
        assert_eq!(
            call_line("signed-1", "signed", "apply", None, b"x", b"a\nb\n", None),
            r#"{"call":"apply","changed":null,"exit":null,"plan":"signed-1","role":"signed","stderr":"a\nb","stdout_empty":false}"#
        );
    }

    #[test]
    fn the_call_record_creates_its_folder_and_writes_each_line() {
        let dir = std::env::temp_dir().join(format!("range-test-out-{}", std::process::id()));
        let out = dir.join("a").join("signed-plans-record");
        let mut record = CallRecord::open(Some(&out)).unwrap();
        record.write("{}").unwrap();
        let path = out.join(CALLS_FILE);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n");
        record.write("[]").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n[]\n");
        // A second open starts the file again.
        CallRecord::open(Some(&out)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        std::fs::remove_dir_all(&dir).unwrap();
        let mut none = CallRecord::open(None).unwrap();
        none.write("{}").unwrap();
        assert!(none.file.is_none());
    }

    #[test]
    fn the_object_state() {
        let sum = format!("{}  /etc/shadow\n", "ab".repeat(32));
        let state = ObjectState::parse(sum.as_bytes(), b"640 0:42 1234\n").unwrap();
        assert_eq!(
            state,
            ObjectState {
                sha256: "ab".repeat(32),
                mode: "640".to_string(),
                owner: "0:42".to_string(),
                inode: "1234".to_string(),
            }
        );
        for (sum, stat) in [
            (&b""[..], &b"640 0:42 1"[..]),
            (b"abc  /etc/shadow\n", b"640 0:42 1"),
            (sum.as_bytes(), b""),
            (sum.as_bytes(), b"640 0 1"),
            (sum.as_bytes(), b"640 0:42"),
            (sum.as_bytes(), b"rw- 0:42 1"),
            (sum.as_bytes(), b"640 0:42 1 2"),
        ] {
            assert!(ObjectState::parse(sum, stat).is_err(), "{stat:?}");
        }
        let mut other = state.clone();
        assert!(state.differences(&other, true).is_empty());
        other.inode = "99".to_string();
        assert!(state.differences(&other, false).is_empty());
        assert_eq!(state.differences(&other, true), ["inode"]);
        other.sha256 = "cd".repeat(32);
        other.owner = "0:0".to_string();
        assert_eq!(
            state.differences(&other, true),
            ["SHA-256", "owner", "inode"]
        );
        other.mode = "600".to_string();
        assert_eq!(
            state.differences(&other, false),
            ["SHA-256", "mode", "owner"]
        );
    }

    #[test]
    fn a_changed_object_names_fields_never_content() {
        let before = b"root:*:20000:0:99999:7:::\nguest:$y$secret:20000:0:99999:7:::\n".to_vec();
        let locked = b"root:*:20000:0:99999:7:::\nguest:!$y$secret:20000:0:99999:7::1:\n".to_vec();
        assert_eq!(
            shadow_difference(&before, &locked, "guest"),
            "the guest line of /etc/shadow differs in: password, expiration date"
        );
        let root_changed = b"root:*:20001:0:99999:7:::\nguest:$y$secret:20000:0:99999:7:::\n";
        assert_eq!(
            shadow_difference(&before, root_changed, "guest"),
            "the guest line of /etc/shadow is the same, so another line differs"
        );
        assert_eq!(
            shadow_difference(&before, b"root:*:1:::::\n", "guest"),
            "the guest line of /etc/shadow is missing"
        );
        assert_eq!(
            shadow_line(b"guests:x\nguest:y\n", "guest"),
            Some(&b"guest:y"[..])
        );
        let state = |sha: &str| ObjectState {
            sha256: sha.repeat(32),
            mode: "640".to_string(),
            owner: "0:42".to_string(),
            inode: "7".to_string(),
        };
        let first = Snapshot {
            state: state("ab"),
            shadow: before.clone(),
        };
        let same = Snapshot {
            state: state("ab"),
            shadow: before.clone(),
        };
        assert!(compare("debian-planted", "x", &first, &same, true).is_ok());
        let changed = Snapshot {
            state: state("cd"),
            shadow: locked,
        };
        let message = compare(
            "debian-planted",
            "the plan_expired refusal",
            &first,
            &changed,
            true,
        )
        .unwrap_err();
        assert!(message.contains("after the plan_expired refusal, the SHA-256 of /etc/shadow"));
        assert!(
            message.ends_with("differs in: password, expiration date"),
            "{message}"
        );
        assert!(!message.contains("secret"), "{message}");
    }

    #[test]
    fn the_random_parts() {
        let a = new_plan_id();
        assert!(protocol::args::valid_plan_id(&a));
        assert_ne!(a, new_plan_id());
        let nonce = random_hex(16);
        assert_eq!(nonce.len(), 32);
        assert!(
            nonce
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        );
    }
}
