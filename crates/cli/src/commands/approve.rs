//! The signing commands of `seawall`: `fix approve`, which signs each plan block and sends it
//! with `fix_approve`, and `fix export`, which writes each block to a file for signing on
//! another machine. The design is docs/designs/check_library.md, "Approver-signed plans"
//! ("Signing" and "Interfaces.").
//!
//! Both commands first ask the gateway for each plan with `plan_show`, check the block against
//! its `block_sha256`, its plan id and its target, and compare its `recipe` with the recipe of this
//! command (`recipe_mismatch`). They take only a pending plan (`plan_not_pending`).
//! `commands/screen.rs` makes the screen of a plan.
//!
//! When `fix approve` signs itself, a person decides. It first makes sure that standard input is a
//! terminal and that `/dev/tty` opens (`terminal_required`), asks for all the plans, and judges the
//! key file: the key is locked with a passphrase, or is a hardware key (`key_not_locked`). Then it
//! shows the screen of each plan on `/dev/tty` and asks its question there. Any answer but `a` ends
//! the command, and no plan is signed (`not_approved`, `declined`). `d` declines the plan at the gateway
//! (`commands/decline.rs`), and a refusal of the gateway ends the command in its place. After the last `a` it takes one
//! signature for each block: with the `ssh-key` crate, after one passphrase prompt for all the
//! plans, or from `/usr/bin/ssh-keygen -Y sign` with `--signer ssh-keygen`. It sends the plans one
//! at a time, in the order given, and stops at the first one that does not end `applied`.
//!
//! With `--signatures`, the signatures come from `<folder>/<plan id>.plan.sig`. The person decided on
//! the machine that signed, so there is no question, and the screen goes to standard output, or to
//! standard error with `--json`. `fix export` prints it the same way.
//!
//! `ssh-keygen` gets no ssh-agent and no askpass program, which could sign with no person. These are
//! rules of the command, against an accident. They do not stop software that runs as the approver,
//! and the gateway cannot see how a key was used or who answered the question.
//!
//! Exit codes: 0 when every plan ended `applied`, or when `fix export` wrote every file. 1
//! otherwise.

use std::fs::{self, DirBuilder};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gateway::limits::valid_reason;
use protocol::args::valid_plan_id;
use protocol::by_hand::ByHand;
use protocol::plan_block::{PlanBlock, parse_utc};
use protocol::recipe::{PlanId, Recipe};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

use super::decline;
use super::fix;
use super::key::{self, MAX_KEY_FILE};
use super::screen::{self, Answer, DeclinedBefore, Entry, Terminal, Tty, Unsigned};
use crate::gateway::{Limits, ask, parse_answer, refusal, request};
use crate::output::Outcome;

/// The namespace of a plan signature.
pub(crate) const NAMESPACE: &str = "seawall-plan";

/// The program of `--signer ssh-keygen`.
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

/// The most bytes of a signature file: the helper takes at most 8192 bytes, block included.
const MAX_SIGNATURE: u64 = 8192;

/// The text after a timeout of `plan_show`.
const SHOW_HINT: &str = "plan_show reads the gateway's plan table and changes nothing: try again";

/// `plan_show` reads the plan table only.
const PLAN_SHOW_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: 64 * 1024,
    timeout_hint: SHOW_HINT,
};

/// Where the signatures come from.
pub(crate) enum Source {
    /// The key file, signed with the `ssh-key` crate.
    Key(PathBuf),
    /// The key file, signed by `/usr/bin/ssh-keygen -Y sign`, for a hardware key.
    SshKeygen(PathBuf),
    /// The folder of `<plan id>.plan.sig` files signed on another machine.
    Folder(PathBuf),
}

/// A plan of the gateway after the checks of its block, with what the screen shows of it.
pub(super) struct Shown {
    pub(super) block: PlanBlock,
    /// The recipe of this command for the block, with the checksum that the block names.
    recipe: Recipe,
    pub(super) plan: PlanId,
    /// The commands by hand for the block.
    pub(super) by_hand: ByHand,
    text: String,
    sha256: String,
    unsigned: Unsigned,
}

impl Shown {
    /// The rows of the screen, which `fix plan`, `fix approve` and `fix export` share.
    pub(super) fn entries(&self) -> Vec<Entry> {
        screen::entries(
            &self.block,
            &self.recipe,
            &self.plan,
            &self.sha256,
            &self.by_hand,
            &self.unsigned,
        )
    }
}

/// A plan as an answer of the gateway gives it, before the checks of its block.
pub(super) struct Given<'a> {
    /// The plan id that was asked for, or that the answer to `fix_plan` gives. It has its form.
    pub(super) id: &'a str,
    pub(super) target: &'a str,
    pub(super) text: &'a str,
    pub(super) sha256: &'a str,
    pub(super) check: Option<&'a str>,
    /// The health checks, each a name with its argument. `None` when they have another form.
    pub(super) health: Option<Vec<String>>,
    pub(super) found_at: Option<&'a Value>,
    /// The last decline of an earlier plan for the finding. An earlier gateway gives none.
    pub(super) declined_before: Option<&'a Value>,
}

/// The health checks of the block's step, as `plan_show` writes them: each name, with its argument
/// for the types that have one.
fn health_checks(block: &PlanBlock) -> Vec<String> {
    let words: Vec<&str> = block.args.iter().map(String::as_str).collect();
    let checks = block.step.health_checks(&words).into_iter();
    checks
        .map(|(health, argument)| fix::with_argument(health.name(), argument.as_deref()))
        .collect()
}

/// The SHA-256 of the bytes as 64 lower-case hex digits.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Asks the gateway for one plan, and gives it with its state at that time. An error is the outcome of
/// the command: the gateway's refusal, `gateway_unreachable`, `bad_response` or `recipe_mismatch`.
pub(super) fn plan_show(
    socket: &Path,
    id: &str,
    command: &str,
) -> Result<(Shown, String), Outcome> {
    let mut shown = None;
    let request = request("plan_show", vec![("plan_id", Value::from(id))]);
    let outcome = ask(
        socket,
        request,
        &PLAN_SHOW_LIMITS,
        |line| match parse_show(line, id, command) {
            Ok(plan) => {
                shown = Some(plan);
                Outcome::success(Vec::new(), Vec::new(), None)
            }
            Err(outcome) => outcome,
        },
    );
    shown.ok_or(outcome)
}

/// Checks the form of a `plan_show` response line: a refusal, or a plan whose block passes
/// [`checked`], with its state, which has the form of a plan state.
fn parse_show(line: &[u8], id: &str, command: &str) -> Result<(Shown, String), Outcome> {
    let bad = |detail: String| Outcome::failure("bad_response", detail, None);
    let map = parse_answer(line).map_err(bad)?;
    if let Some(outcome) = refusal(&map, command) {
        return Err(outcome);
    }
    let field = |key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| bad(format!("the plan_show response has no string {key}")))
    };
    let Some(Value::Object(card)) = map.get("card") else {
        return Err(bad("the plan_show response has no card object".into()));
    };
    let health = card.get("health").and_then(Value::as_array);
    let given = Given {
        id,
        target: field("target")?,
        text: field("block")?,
        sha256: field("block_sha256")?,
        check: card.get("check").and_then(Value::as_str),
        health: health.and_then(|checks| {
            let texts = checks
                .iter()
                .map(|check| check.as_str().map(str::to_string));
            texts.collect()
        }),
        found_at: map.get("found_at"),
        declined_before: map.get("declined_before"),
    };
    let shown = checked(&given).map_err(|(error, detail)| Outcome::failure(error, detail, None))?;
    let (key, form) = fix::STATE;
    if !fix::has_form(map.get(key), form) {
        return Err(bad(format!(
            "the plan_show response has no {key} of its form"
        )));
    }
    Ok((shown, field(key)?.to_string()))
}

/// Checks the block of a plan that `plan_show` or `fix_plan` gave: it parses, has the SHA-256
/// `block_sha256`, and names the plan id and the target. The answer must have the check of the block's
/// finding and the health checks of the block's step. The recipe of the block must be the one of this
/// command, because the screen shows the texts of this command, and the guard delay must fit the step.
/// An error is the error of the command and its text, which names the plan id. The text never holds a
/// value of the gateway that did not pass its check, because such a value can add or hide lines on a
/// terminal.
pub(super) fn checked(given: &Given<'_>) -> Result<Shown, (&'static str, String)> {
    let id = given.id;
    let bad = |detail: String| ("bad_response", detail);
    if sha256_hex(given.text.as_bytes()) != given.sha256 {
        return Err(bad(format!(
            "the block of plan {id} does not have the SHA-256 block_sha256"
        )));
    }
    let block = PlanBlock::parse(given.text.as_bytes()).map_err(|e| {
        bad(format!(
            "the block of plan {id} is not a plan block: {}",
            e.reason()
        ))
    })?;
    if block.plan_id != id || block.target != given.target {
        return Err(bad(format!(
            "the block names plan {} on {}, and the answer to plan {id} does not",
            block.plan_id, block.target
        )));
    }
    if given.check != Some(block.finding.check.as_str()) {
        return Err(bad(format!(
            "the answer to plan {id} does not name the check of its block"
        )));
    }
    let health = health_checks(&block);
    if given.health.as_ref() != Some(&health) {
        return Err(bad(format!(
            "the health checks of plan {id} are not those of its step"
        )));
    }
    let found_at = match given.found_at {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_str().filter(|time| parse_utc(time).is_ok()) {
            Some(time) => Some(time.to_string()),
            None => {
                return Err(bad(format!(
                    "the found_at of plan {id} is not a time in UTC"
                )));
            }
        },
    };
    let declined_before = match given.declined_before {
        None | Some(Value::Null) => None,
        Some(value) => Some(declined_before(value).ok_or_else(|| {
            bad(format!(
                "the declined_before of plan {id} does not have its form"
            ))
        })?),
    };
    let Some((recipe, plan)) = Recipe::of_block(&block).zip(PlanId::new(id)) else {
        return Err((
            "recipe_mismatch",
            format!(
                "the recipe of plan {id} is not the one of this command: install the command and the \
                 gateway of one release, restart the gateway and make a new plan"
            ),
        ));
    };
    let by_hand =
        ByHand::new(&block).map_err(|why| bad(format!("plan {id} has no commands: {why}")))?;
    Ok(Shown {
        block,
        recipe,
        plan,
        by_hand,
        text: given.text.to_string(),
        sha256: given.sha256.to_string(),
        unsigned: Unsigned {
            found_at,
            health,
            declined_before,
        },
    })
}

/// The `declined_before` of an answer, or `None` when a field does not have its form. The name of the
/// user and the reason reach the terminal, so both have the form of a reason.
fn declined_before(value: &Value) -> Option<DeclinedBefore> {
    let text = |key: &str| match value.get(key)? {
        Value::Null => Some(None),
        text => text
            .as_str()
            .filter(|text| valid_reason(text))
            .map(|text| Some(text.to_string())),
    };
    value
        .get("plan_id")?
        .as_str()
        .filter(|id| valid_plan_id(id))?;
    let at = value.get("at")?.as_str()?;
    parse_utc(at).ok()?;
    Some(DeclinedBefore {
        at: at.to_string(),
        by: text("by")?,
        reason: text("reason")?,
    })
}

/// Prints the screen of each plan now: on standard output, or on standard error with `--json`, whose
/// standard output is one JSON line.
fn print_now(shown: &[Shown], as_json: bool) {
    let screens: Vec<String> = shown.iter().map(|p| screen::render(&p.entries())).collect();
    let text = screens.join("\n");
    // A closed output leaves nothing to report the error to.
    if as_json {
        let _ = io::stderr().write_all(text.as_bytes());
    } else {
        let mut out = io::stdout().lock();
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
    }
}

/// Asks the gateway for each plan. Nothing is printed before all of them have passed their checks and
/// are pending: nobody can approve another plan, and its card would tell of a decision that is past.
/// A plan can still change after this, so the gateway checks it again at `fix_approve`.
fn show_all(socket: &Path, plans: &[String], command: &str) -> Result<Vec<Shown>, Outcome> {
    let pending = |id: &String| {
        let (shown, state) = plan_show(socket, id, command)?;
        if state != "pending" {
            let detail = format!(
                "the state of plan {id} is {state}, so nobody can approve it. This command signs and \
                 sends nothing"
            );
            return Err(Outcome::failure("plan_not_pending", detail, None));
        }
        Ok(shown)
    };
    plans.iter().map(pending).collect()
}

/// Judges the bytes of the key file, before any prompt. It takes an Ed25519 key that is locked
/// with a passphrase, and with `hardware` (`--signer ssh-keygen`) also a hardware key, whose lock
/// is the touch: the gateway and the helper refuse a signature without the touch flag. An error is
/// the error of the command and its text.
fn judge_key(
    path: &Path,
    bytes: &[u8],
    hardware: bool,
) -> Result<PrivateKey, (&'static str, String)> {
    let key = PrivateKey::from_openssh(bytes).map_err(|e| {
        (
            "key_invalid",
            format!("{} is not an OpenSSH private key: {e}", path.display()),
        )
    })?;
    match key.algorithm() {
        Algorithm::SkEd25519 if hardware => Ok(key),
        Algorithm::Ed25519 if key.is_encrypted() => Ok(key),
        Algorithm::Ed25519 => Err((
            "key_not_locked",
            format!(
                "{0} has no passphrase, so any program that can read it can sign: set one with \
                 ssh-keygen -p -f {0}, or use a hardware key",
                path.display()
            ),
        )),
        Algorithm::SkEd25519 => Err((
            "key_invalid",
            format!(
                "{} is a hardware key: sign with --signer ssh-keygen",
                path.display()
            ),
        )),
        other => Err((
            "key_invalid",
            format!(
                "{} is a {other} key: an approver key is ssh-ed25519 or \
                 sk-ssh-ed25519@openssh.com",
                path.display()
            ),
        )),
    }
}

/// Reads and judges the key file. An error is the outcome of the command.
fn read_key(path: &Path, hardware: bool) -> Result<PrivateKey, Outcome> {
    let bytes = key::read_small(path, MAX_KEY_FILE)
        .map_err(|detail| Outcome::failure("key_invalid", detail, None))?;
    judge_key(path, &bytes, hardware)
        .map_err(|(error, detail)| Outcome::failure(error, detail, None))
}

/// Opens a locked key with one passphrase prompt on the terminal. An error is the text for
/// `key_invalid`.
fn unlock(path: &Path, key: &PrivateKey) -> Result<PrivateKey, String> {
    let passphrase = key::prompt_passphrase(&format!("Passphrase for {}: ", path.display()))?;
    key.decrypt(passphrase.as_bytes())
        .map_err(|_| format!("the passphrase does not open {}", path.display()))
}

/// Signs the block with the key: an armored `SSHSIG` that ends in one line feed.
fn sign_with(key: &PrivateKey, block: &[u8]) -> Result<String, String> {
    key.sign(NAMESPACE, HashAlg::Sha512, block)
        .and_then(|sig| sig.to_pem(LineEnding::LF))
        .map(ended)
        .map_err(|e| format!("cannot sign the block: {e}"))
}

/// The signature with exactly one line feed at its end.
fn ended(signature: String) -> String {
    format!("{}\n", signature.trim_end_matches('\n'))
}

/// A private folder for one `ssh-keygen` run, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Scratch> {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("seawall-sign-{}-{n}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Scratch(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Signs the block with `/usr/bin/ssh-keygen -Y sign -n seawall-plan -f <key> <file>` on a
/// file in a private temporary folder. `ssh-keygen` asks for the passphrase or the touch of a
/// hardware key itself, on the terminal only: with no `SSH_AUTH_SOCK` it finds no ssh-agent, and
/// with `SSH_ASKPASS_REQUIRE=never` it starts no askpass program. An error is the text for
/// `signing_failed`.
fn sign_with_ssh_keygen(key: &Path, id: &str, block: &[u8]) -> Result<String, String> {
    let scratch = Scratch::new().map_err(|e| format!("cannot create a temporary folder: {e}"))?;
    let file = scratch.0.join(format!("{id}.plan"));
    fs::write(&file, block).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    let status = Command::new(SSH_KEYGEN)
        .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
        .arg(key)
        .arg(&file)
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run {SSH_KEYGEN}: {e}"))?;
    if !status.success() {
        return Err(format!("{SSH_KEYGEN} -Y sign ended with {status}"));
    }
    let sig = scratch.0.join(format!("{id}.plan.sig"));
    read_signature(&sig)
}

/// Reads a signature file of at most 8192 bytes.
fn read_signature(path: &Path) -> Result<String, String> {
    let bytes = key::read_small(path, MAX_SIGNATURE)?;
    String::from_utf8(bytes)
        .map(ended)
        .map_err(|_| format!("{} is not UTF-8", path.display()))
}

/// The approver's key after its judgement, before anybody unlocks it.
enum Signer {
    /// The key signs with the `ssh-key` crate. The path is for the prompt.
    Key(PathBuf, Box<PrivateKey>),
    /// `ssh-keygen` signs with the key file at this path, which it reads again.
    SshKeygen(PathBuf),
}

impl Signer {
    /// Signs every plan, in order, after one passphrase prompt or with a prompt or a touch for each.
    fn sign(&self, shown: &[Shown]) -> Result<Vec<String>, Outcome> {
        let failed = |detail| Outcome::failure("signing_failed", detail, None);
        match self {
            Signer::Key(path, locked) => {
                let key =
                    unlock(path, locked).map_err(|d| Outcome::failure("key_invalid", d, None))?;
                let sign = |plan: &Shown| sign_with(&key, plan.text.as_bytes()).map_err(failed);
                shown.iter().map(sign).collect()
            }
            Signer::SshKeygen(path) => {
                let sign = |plan: &Shown| {
                    sign_with_ssh_keygen(path, &plan.block.plan_id, plan.text.as_bytes())
                        .map_err(failed)
                };
                shown.iter().map(sign).collect()
            }
        }
    }
}

/// The signatures that were made on another machine, in the order of the plans.
fn signatures_of(folder: &Path, shown: &[Shown]) -> Result<Vec<String>, Outcome> {
    shown
        .iter()
        .map(|plan| {
            read_signature(&folder.join(format!("{}.plan.sig", plan.block.plan_id)))
                .map_err(|d| Outcome::failure("signature_unreadable", d, None))
        })
        .collect()
}

fn terminal_required(why: &str) -> Outcome {
    Outcome::failure(
        "terminal_required",
        format!(
            "{why}: a person runs this command, reads the plan and answers on the terminal. Nothing \
             is signed or sent. To sign on another machine, use fix export and --signatures"
        ),
        None,
    )
}

/// Shows the screen of each plan on the terminal and asks for the decision. An error is the outcome of
/// the command: any answer but `a` ends it, and then no plan is signed. `d` declines the plan at the
/// gateway.
pub(super) fn decide(
    terminal: &mut impl Terminal,
    socket: &Path,
    shown: &[Shown],
    fingerprint: &str,
) -> Result<(), Outcome> {
    let broken = |e: io::Error| terminal_required(&format!("the terminal failed: {e}"));
    let also = if shown.len() > 1 {
        ", also for the other plans of this command"
    } else {
        ""
    };
    for plan in shown {
        let id = &plan.plan;
        let mut entries = plan.entries();
        entries.push(screen::signed_by(fingerprint));
        let text = format!("\n{}", screen::render(&entries));
        match screen::ask(terminal, &text, &plan.by_hand).map_err(broken)? {
            Answer::Approve => {}
            Answer::Nothing => {
                return Err(Outcome::failure(
                    "not_approved",
                    format!("plan {id} got no approval, so nothing is signed or sent{also}"),
                    None,
                ));
            }
            Answer::Decline => {
                let fingerprint = decline::ask_and_send(terminal, socket, plan)?;
                let detail = format!("plan {id} is declined, so this command signs nothing{also}");
                return Err(Outcome::failure("declined", detail, fingerprint));
            }
        }
    }
    Ok(())
}

/// The plans and the signatures of a person at this terminal. The terminal comes before every request,
/// and the key before the first screen, so nobody reads a plan that they cannot sign here.
fn signed_here(
    socket: &Path,
    plans: &[String],
    key: &Path,
    ssh_keygen: bool,
) -> Result<(Vec<Shown>, Vec<String>), Outcome> {
    if !io::stdin().is_terminal() {
        return Err(terminal_required("standard input is not a terminal"));
    }
    let mut tty =
        Tty::open().map_err(|e| terminal_required(&format!("/dev/tty does not open: {e}")))?;
    let shown = show_all(socket, plans, "fix approve")?;
    let (signer, fingerprint) = if ssh_keygen {
        // `ssh-keygen` follows a link and `read_key` refuses one, so both get the resolved path.
        let path = fs::canonicalize(key).map_err(|e| {
            let detail = format!("cannot read {}: {e}", key.display());
            Outcome::failure("key_invalid", detail, None)
        })?;
        let fingerprint = read_key(&path, true)?.fingerprint(HashAlg::Sha256);
        (Signer::SshKeygen(path), fingerprint)
    } else {
        let locked = read_key(key, false)?;
        let fingerprint = locked.fingerprint(HashAlg::Sha256);
        (
            Signer::Key(key.to_path_buf(), Box::new(locked)),
            fingerprint,
        )
    };
    decide(&mut tty, socket, &shown, &fingerprint.to_string())?;
    let signatures = signer.sign(&shown)?;
    Ok((shown, signatures))
}

/// `fix approve [--key <file>] [--signer ssh-keygen] [--signatures <folder>] <plan>...`.
///
/// `--signatures` needs no terminal and asks nothing: the person decided and signed on another machine.
pub(crate) fn approve(socket: &Path, plans: &[String], source: &Source, as_json: bool) -> Outcome {
    let signed = match source {
        Source::Key(key) => signed_here(socket, plans, key, false),
        Source::SshKeygen(key) => signed_here(socket, plans, key, true),
        Source::Folder(folder) => show_all(socket, plans, "fix approve").and_then(|shown| {
            print_now(&shown, as_json);
            let signatures = signatures_of(folder, &shown)?;
            Ok((shown, signatures))
        }),
    };
    let (shown, signatures) = match signed {
        Ok(signed) => signed,
        Err(outcome) => return outcome,
    };
    let mut outcomes = Vec::new();
    for (plan, signature) in shown.iter().zip(signatures) {
        let block = &plan.block;
        let outcome = fix::approve_signed(socket, &block.plan_id, &block.target, &signature);
        let stop = outcome.code != 0;
        outcomes.push(outcome);
        if stop {
            break;
        }
    }
    let not_sent: Vec<&str> = plans[outcomes.len()..].iter().map(String::as_str).collect();
    combine(outcomes, &not_sent)
}

/// One outcome for the plans sent: the outcome of the plan itself when there is one plan, else
/// an object with the JSON of each plan under `plans`.
fn combine(mut outcomes: Vec<Outcome>, not_sent: &[&str]) -> Outcome {
    if outcomes.len() == 1 && not_sent.is_empty() {
        return outcomes.remove(0);
    }
    let code = outcomes.iter().map(|o| o.code).max().unwrap_or(1);
    let fingerprint = outcomes.iter().rev().find_map(|o| o.fingerprint.clone());
    let error_text = outcomes.iter().find_map(|o| o.error_text.clone());
    let mut lines = Vec::new();
    let mut json_plans = Vec::new();
    for outcome in outcomes {
        lines.extend(outcome.lines.iter().cloned());
        json_plans.push(Value::Object(outcome.json));
    }
    for id in not_sent {
        lines.push(format!("plan: {id} not sent"));
    }
    let mut json = Map::new();
    json.insert("ok".into(), Value::Bool(code == 0));
    json.insert("plans".into(), Value::Array(json_plans));
    json.insert(
        "not_sent".into(),
        Value::Array(not_sent.iter().map(|id| Value::from(*id)).collect()),
    );
    Outcome {
        json,
        lines,
        error_text,
        fingerprint,
        code,
    }
}

/// `fix export <plan>... --out <folder>`: writes each block as `<folder>/<plan id>.plan`,
/// mode 0644, in a folder that it creates with mode 0700 when it is missing. It refuses a file
/// that exists, and checks every plan before it writes any.
pub(crate) fn export(socket: &Path, plans: &[String], out: &Path, as_json: bool) -> Outcome {
    let shown = match show_all(socket, plans, "fix export") {
        Ok(shown) => shown,
        Err(outcome) => return outcome,
    };
    print_now(&shown, as_json);
    let files: Vec<PathBuf> = shown
        .iter()
        .map(|plan| out.join(format!("{}.plan", plan.block.plan_id)))
        .collect();
    if let Some(file) = files.iter().find(|f| fs::symlink_metadata(f).is_ok()) {
        return Outcome::failure(
            "export_failed",
            format!(
                "{} exists: the command never replaces a file",
                file.display()
            ),
            None,
        );
    }
    if let Err(e) = DirBuilder::new().recursive(true).mode(0o700).create(out) {
        return Outcome::failure(
            "export_failed",
            format!("cannot create {}: {e}", out.display()),
            None,
        );
    }
    let mut lines = Vec::new();
    let mut written = Vec::new();
    for (plan, file) in shown.iter().zip(&files) {
        if let Err(e) = write_new(file, plan.text.as_bytes()) {
            return Outcome::failure(
                "export_failed",
                format!("cannot write {}: {e}", file.display()),
                None,
            );
        }
        lines.push(format!("written: {}", file.display()));
        written.push(serde_json::json!({
            "plan_id": plan.block.plan_id,
            "target": plan.block.target,
            "file": file.display().to_string(),
            "block_sha256": plan.sha256,
        }));
    }
    Outcome::success(vec![("plans", Value::Array(written))], lines, None)
}

/// Writes a new file with mode 0644, which the umask does not narrow.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::plan_block::Finding;
    use protocol::recipe::checksum_of;
    use protocol::release::Family;
    use protocol::steps::StepType;
    use serde_json::json;

    /// The block with the checksum of the recipe of its step.
    fn block() -> PlanBlock {
        let mut block = PlanBlock {
            target: "web-1".into(),
            host_key: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
            plan_id: "p0123456789abcdef".into(),
            finding: Finding {
                check: "management-port-public".into(),
                item: Some("5432".into()),
            },
            step: StepType::FirewallRestrictPort,
            args: vec!["5432".into(), "10.0.0.0/8".into()],
            guard: Some(300),
            recipe: String::new(),
            not_after: 1_798_000_000,
            nonce: "0123456789abcdef0123456789abcdef".into(),
        };
        let recipe = checksum_of(
            block.step,
            &block.args,
            &block.plan_id,
            block.guard,
            Family::Debian,
        );
        block.recipe = recipe.unwrap();
        block
    }

    fn response(text: &str) -> Vec<u8> {
        json!({
            "ok": true,
            "plan_id": "p0123456789abcdef",
            "target": "web-1",
            "block": text,
            "block_sha256": sha256_hex(text.as_bytes()),
            "card": {"check": "management-port-public", "step": "firewall_restrict_port", "words": ["5432", "10.0.0.0/8"], "health": ["ssh_reconnect", "tcp_connect 5432"], "worst_effect": "x"},
            "not_after": "2026-12-23T00:26:40Z",
            "state": "pending",
        })
        .to_string()
        .into_bytes()
    }

    /// The time of an earlier gateway is missing. A time of another form is free text of the gateway.
    #[test]
    fn the_time_of_the_finding_has_its_form_or_is_missing() {
        let text = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        let time = "2026-12-18T08:14:00Z";
        for (found_at, want) in [
            (None, Some(None)),
            (Some(Value::Null), Some(None)),
            (Some(json!(time)), Some(Some(time))),
            (Some(json!(format!("{time}\nplan: p1"))), None),
            (Some(json!(1_798_000_000)), None),
        ] {
            let mut answer: Value = serde_json::from_slice(&response(&text)).unwrap();
            if let Some(found_at) = found_at {
                answer["found_at"] = found_at;
            }
            let line = answer.to_string().into_bytes();
            match (parse_show(&line, "p0123456789abcdef", "fix approve"), want) {
                (Ok((shown, _)), Some(want)) => {
                    assert_eq!(shown.unsigned.found_at.as_deref(), want)
                }
                (Err(outcome), None) => {
                    assert_eq!(outcome.json["error"], "bad_response");
                    let printed = outcome.error_text.unwrap();
                    assert!(!printed.contains('\n'), "{printed:?}");
                }
                (shown, want) => panic!("{} for {want:?}: {answer}", shown.is_ok()),
            }
        }
    }

    /// The name and the reason of an earlier decline are free text of the gateway.
    #[test]
    fn an_earlier_decline_has_its_form_or_is_missing() {
        let text = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        let whole =
            json!({"plan_id": "p1", "at": "2026-12-18T08:14:00Z", "by": "alice", "reason": "ours"});
        let with = |key: &str, value: Value| {
            let mut declined = whole.clone();
            declined[key] = value;
            Some(declined)
        };
        let row = |why| Some(format!("on 2026-12-18T08:14:00Z by {why}"));
        for (declined, want) in [
            (None, Some(None)),
            (Some(Value::Null), Some(None)),
            (Some(whole.clone()), Some(row("alice. Reason: ours"))),
            (
                with("reason", Value::Null),
                Some(row("alice. No reason was given")),
            ),
            (
                with("by", Value::Null),
                Some(row("an unknown user. Reason: ours")),
            ),
            (with("reason", json!("a\u{1b}[2K")), None),
            (with("by", json!("a\nPlan  p1")), None),
            (with("at", json!("today")), None),
            (with("plan_id", json!("a b")), None),
            (Some(json!({"plan_id": "p1"})), None),
            (Some(json!("ours")), None),
        ] {
            let mut answer: Value = serde_json::from_slice(&response(&text)).unwrap();
            if let Some(declined) = declined {
                answer["declined_before"] = declined;
            }
            let line = answer.to_string().into_bytes();
            let got = match parse_show(&line, "p0123456789abcdef", "fix approve") {
                Ok((shown, _)) => Some(shown.unsigned.declined_before.map(|d| d.text())),
                Err(outcome) => {
                    assert_eq!(outcome.json["error"], "bad_response");
                    None
                }
            };
            assert_eq!(got, want, "{answer}");
        }
    }

    /// The question offers the commands by hand, which such a block does not have.
    #[test]
    fn a_guard_delay_that_does_not_fit_the_step_is_a_bad_response() {
        let mut block = block();
        block.guard = None;
        let recipe = checksum_of(
            block.step,
            &block.args,
            &block.plan_id,
            block.guard,
            Family::Debian,
        );
        block.recipe = recipe.unwrap();
        let text = String::from_utf8(block.to_bytes().unwrap()).unwrap();
        let Err(outcome) = parse_show(&response(&text), "p0123456789abcdef", "fix approve") else {
            panic!("accepted a firewall fix without an undo timer");
        };
        assert_eq!(outcome.json["error"], "bad_response");
    }

    #[test]
    fn a_block_that_does_not_match_is_a_bad_response() {
        let text = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        let mut wrong_sha: Value = serde_json::from_slice(&response(&text)).unwrap();
        wrong_sha["block_sha256"] = json!("0".repeat(64));
        let mut wrong_check: Value = serde_json::from_slice(&response(&text)).unwrap();
        wrong_check["card"]["check"] = json!("ssh-password-login");
        let mut no_state: Value = serde_json::from_slice(&response(&text)).unwrap();
        no_state["state"] = Value::Null;
        let mut other = block();
        other.plan_id = "p1111111111111111".into();
        let other = String::from_utf8(other.to_bytes().unwrap()).unwrap();
        for (line, id) in [
            (wrong_sha.to_string().into_bytes(), "p0123456789abcdef"),
            (wrong_check.to_string().into_bytes(), "p0123456789abcdef"),
            (no_state.to_string().into_bytes(), "p0123456789abcdef"),
            (response("seawall-plan 1\n"), "p0123456789abcdef"),
            (response(&other), "p0123456789abcdef"),
            (response(&text), "p2"),
            (b"{\"ok\":true}".to_vec(), "p0123456789abcdef"),
            (b"[]".to_vec(), "p0123456789abcdef"),
        ] {
            let Err(outcome) = parse_show(&line, id, "fix approve") else {
                panic!("accepted {}", String::from_utf8_lossy(&line));
            };
            assert_eq!(outcome.json["error"], "bad_response");
        }
        let Err(outcome) = parse_show(
            br#"{"ok":false,"error":"unknown_plan"}"#,
            "p2",
            "fix approve",
        ) else {
            panic!("accepted a refusal");
        };
        assert_eq!(outcome.json["error"], "unknown_plan");
    }

    /// The texts of the screen are those of this command, so a person would sign a recipe that they did
    /// not see.
    #[test]
    fn a_block_with_another_recipe_is_not_shown() {
        let mut block = block();
        block.recipe = "0".repeat(64);
        let text = String::from_utf8(block.to_bytes().unwrap()).unwrap();
        let Err(outcome) = parse_show(&response(&text), "p0123456789abcdef", "fix approve") else {
            panic!("accepted another recipe");
        };
        assert_eq!(outcome.json["error"], "recipe_mismatch");
    }

    #[test]
    fn a_card_whose_health_checks_are_not_those_of_the_step_is_refused() {
        let text = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        for health in [
            json!([]),
            json!(null),
            json!(["ssh_reconnect"]),
            json!(["tcp_connect 5432", "ssh_reconnect"]),
            json!(["ssh_reconnect", "tcp_connect"]),
            json!(["ssh_reconnect", "tcp_connect 22"]),
            json!(["ssh_reconnect", "ports_unchanged"]),
            json!(["ssh_reconnect", "tcp_connect 5432", "units_unchanged"]),
        ] {
            let mut answer: Value = serde_json::from_slice(&response(&text)).unwrap();
            answer["card"]["health"] = health.clone();
            let line = answer.to_string().into_bytes();
            let Err(outcome) = parse_show(&line, "p0123456789abcdef", "fix approve") else {
                panic!("accepted {health}");
            };
            assert_eq!(outcome.json["error"], "bad_response");
        }
        // No block has a step that the helper does not perform yet, so this takes the fields.
        let mut block = block();
        block.step = StepType::ServiceEnable;
        block.args = vec!["cron".into()];
        let checks = ["ssh_reconnect", "fact_value unit cron.service"];
        assert_eq!(health_checks(&block), checks);
    }

    /// No text of the gateway reaches the terminal when it does not have its closed form.
    #[test]
    fn a_text_out_of_its_form_is_a_bad_response_and_is_not_printed() {
        let long = "a".repeat(65);
        let texts = [
            "a\nplan: p1",
            "a\u{1b}[2K",
            "a\u{202e}b",
            "http_get",
            long.as_str(),
        ];
        let block = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        let good: Value = serde_json::from_slice(&response(&block)).unwrap();
        let refused = json!({"ok": false, "error": "unknown_plan"});
        for text in texts {
            for (answer, field) in [
                (&good, "/card/check"),
                (&good, "/card/health/0"),
                (&good, "/block_sha256"),
                (&good, "/target"),
                (&good, "/state"),
                (&refused, "/error"),
            ] {
                // The unknown health check has the form of a refusal reason and of a state.
                if ["/error", "/state"].contains(&field) && text == "http_get" {
                    continue;
                }
                let mut answer = answer.clone();
                *answer.pointer_mut(field).unwrap() = json!(text);
                let line = answer.to_string().into_bytes();
                let Err(outcome) = parse_show(&line, "p0123456789abcdef", "fix approve") else {
                    panic!("accepted {text:?} in {field}");
                };
                assert_eq!(outcome.json["error"], "bad_response", "{field}");
                let printed = outcome.error_text.unwrap();
                assert!(!printed.contains(text), "{field}: {printed:?}");
                assert!(
                    printed.chars().all(|c| (' '..='~').contains(&c)),
                    "{field}: {printed:?}"
                );
            }
        }
    }

    /// The judge of the key file, for each signer: `ssh_key` first, then `ssh-keygen`.
    fn judged(text: &str) -> [Result<(), &'static str>; 2] {
        [false, true].map(|hardware| {
            judge_key(Path::new("k"), text.as_bytes(), hardware)
                .map(|_| ())
                .map_err(|(error, _)| error)
        })
    }

    #[test]
    fn a_key_file_is_locked_or_a_hardware_key() {
        use ssh_key::private::{Ed25519Keypair, KeypairData, SkEd25519};
        let text = |key: &PrivateKey| key.to_openssh(LineEnding::LF).unwrap().to_string();
        let pair = Ed25519Keypair::from_seed(&[7; 32]);
        let public = ssh_key::public::SkEd25519::new(pair.public, "ssh:");
        let open = PrivateKey::from(pair);
        assert_eq!(judged(&text(&open)), [Err("key_not_locked"); 2]);
        let locked = open.encrypt(&mut rand::rng(), b"test pass").unwrap();
        assert_eq!(judged(&text(&locked)), [Ok(()); 2]);
        // A hardware key file has no passphrase here: its handle is of no use without the device.
        let hardware = SkEd25519::new(public, 0x01, vec![9; 64]).unwrap();
        let hardware = PrivateKey::new(KeypairData::SkEd25519(hardware), "fido").unwrap();
        assert!(!hardware.is_encrypted());
        assert_eq!(judged(&text(&hardware)), [Err("key_invalid"), Ok(())]);
        let public_line = open.public_key().to_openssh().unwrap();
        for other in [public_line.as_str(), "", "not a key\n"] {
            assert_eq!(judged(other), [Err("key_invalid"); 2], "{other:?}");
        }
    }

    #[test]
    fn a_signature_ends_in_one_line_feed() {
        assert_eq!(ended("a\n\n".into()), "a\n");
        assert_eq!(ended("a".into()), "a\n");
    }
}
