//! The signing commands of `seawall`: `fix approve`, which signs each plan block and sends it
//! with `fix_approve`, and `fix export`, which writes each block to a file for signing on
//! another machine. The design is docs/designs/check_library.md, "Approver-signed plans"
//! ("Signing" and "Interfaces.").
//!
//! Both commands first ask the gateway for each plan with `plan_show`, check the block against its
//! `block_sha256`, its plan id and its target, compare its `recipe` with the recipe of this command
//! (`recipe_mismatch`), and print the fix card from the block. The card goes to standard output, or
//! to standard error with `--json`, before any signature.
//!
//! `fix approve` then takes one signature for each block: from the key file with the `ssh-key`
//! crate, after one passphrase prompt for all the plans; from `/usr/bin/ssh-keygen -Y sign`
//! with `--signer ssh-keygen`; or from `<folder>/<plan id>.plan.sig` with `--signatures`. It
//! sends the plans one at a time, in the order given, and stops at the first one that does not
//! end `applied`.
//!
//! When it signs itself, `fix approve` needs a person: standard input is a terminal
//! (`terminal_required`), and the key is locked with a passphrase that is typed there, or is a
//! hardware key (`key_not_locked`). `ssh-keygen` gets no ssh-agent and no askpass program, which
//! could sign with no person. These are rules of the command, against an accident. They do not
//! stop software that runs as the approver, and the gateway cannot see how a key was used.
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

use protocol::plan_block::{PlanBlock, format_utc};
use protocol::recipe::checksum_of;
use protocol::steps::StepType;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

use super::fix;
use super::key::{self, MAX_KEY_FILE};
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

/// A plan as `plan_show` gave it, after the checks of the block.
pub(super) struct Shown {
    pub(super) block: PlanBlock,
    text: String,
    sha256: String,
    /// The health checks of the block's step, which the gateway gave too.
    health: Vec<String>,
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

/// Asks the gateway for one plan. An error is the outcome of the command: the gateway's refusal,
/// `gateway_unreachable`, `bad_response` or `recipe_mismatch`.
pub(super) fn plan_show(socket: &Path, id: &str, command: &str) -> Result<Shown, Outcome> {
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

/// Checks a `plan_show` response line: a refusal, or a plan whose block parses, has the SHA-256
/// `block_sha256`, and names the plan id asked for and the response's target. The card must have
/// the check of the block's finding and the health checks of the block's step. The recipe of the
/// block must be the one of this command, because the card shows the texts of this command. An
/// error text never holds a value of the gateway that did not pass its check, because such a value
/// can add or hide lines on a terminal.
fn parse_show(line: &[u8], id: &str, command: &str) -> Result<Shown, Outcome> {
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
    let text = field("block")?;
    let sha256 = field("block_sha256")?;
    let target = field("target")?;
    let Some(Value::Object(card)) = map.get("card") else {
        return Err(bad("the plan_show response has no card object".into()));
    };
    if sha256_hex(text.as_bytes()) != sha256 {
        return Err(bad(format!(
            "the block of plan {id} does not have the SHA-256 block_sha256"
        )));
    }
    let block = PlanBlock::parse(text.as_bytes()).map_err(|e| {
        bad(format!(
            "the block of plan {id} is not a plan block: {}",
            e.reason()
        ))
    })?;
    if block.plan_id != id || block.target != target {
        return Err(bad(format!(
            "the block names plan {} on {}, and the answer to plan {id} does not",
            block.plan_id, block.target
        )));
    }
    if card.get("check").and_then(Value::as_str) != Some(block.finding.check.as_str()) {
        return Err(bad(format!(
            "the card of plan {id} does not name the check of its block"
        )));
    }
    let health = health_checks(&block);
    let given = card.get("health").and_then(Value::as_array);
    if !given.is_some_and(|given| given.iter().eq(health.iter())) {
        return Err(bad(format!(
            "the health checks of plan {id} are not those of its step"
        )));
    }
    if checksum_of(block.step, &block.args, &block.plan_id, block.guard).as_ref()
        != Some(&block.recipe)
    {
        return Err(Outcome::failure(
            "recipe_mismatch",
            format!(
                "the recipe of plan {id} is not the one of this command: install the command and the \
                 gateway of one release, restart the gateway and make a new plan"
            ),
            None,
        ));
    }
    Ok(Shown {
        block,
        text: text.to_string(),
        sha256: sha256.to_string(),
        health,
    })
}

/// The fix card of a block: what the approver signs. The signature does not cover the line
/// `health checks`, which comes from the gateway: `parse_show` takes only the health checks of the
/// step. Every other line comes from the block, which the signature covers, and from
/// `crates/protocol`.
fn card_lines(shown: &Shown) -> Vec<String> {
    let block = &shown.block;
    let step: StepType = block.step;
    let args = if block.args.is_empty() {
        "-".to_string()
    } else {
        block.args.join(" ")
    };
    let not_after = format_utc(block.not_after).unwrap_or_else(|_| block.not_after.to_string());
    vec![
        format!("plan: {}", block.plan_id),
        format!("target: {}", block.target),
        format!("host key: {}", block.host_key),
        format!("finding: {}", block.finding),
        format!("step: {} {args}", step.name()),
        format!("what changes: {}", step.description()),
        format!("worst effect: {}", step.worst_effect()),
        format!("health checks: {}", shown.health.join(", ")),
        match block.guard {
            Some(delay) => format!(
                "guard delay: {delay} seconds: the target reverses the step by itself when the \
                 tool does not confirm it in time"
            ),
            None => "guard delay: none".to_string(),
        },
        format!("not after: {not_after}"),
        format!("block sha256: {}", shown.sha256),
        format!(
            "revocation: until {not_after}, this signed plan can still reach the target after \
             the key is revoked, if an attacker holds the executor. When a key is lost, remove it \
             from the approvers file of every target first"
        ),
    ]
}

/// Prints the lines now: on standard output, or on standard error with `--json`, whose standard
/// output is one JSON line.
fn print_now(lines: &[String], as_json: bool) {
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    // A closed output leaves nothing to report the error to.
    if as_json {
        let _ = io::stderr().write_all(text.as_bytes());
    } else {
        let mut out = io::stdout().lock();
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
    }
}

/// Asks for each plan and prints its card.
fn show_all(
    socket: &Path,
    plans: &[String],
    command: &str,
    as_json: bool,
) -> Result<Vec<Shown>, Outcome> {
    let mut shown = Vec::new();
    for id in plans {
        let plan = plan_show(socket, id, command)?;
        print_now(&card_lines(&plan), as_json);
        shown.push(plan);
    }
    Ok(shown)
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

/// The signature of each plan, in order. An error is the outcome of the command.
fn signatures(source: &Source, shown: &[Shown]) -> Result<Vec<String>, Outcome> {
    match source {
        Source::Key(path) => {
            let locked = read_key(path, false)?;
            let key =
                unlock(path, &locked).map_err(|d| Outcome::failure("key_invalid", d, None))?;
            shown
                .iter()
                .map(|plan| {
                    sign_with(&key, plan.text.as_bytes())
                        .map_err(|d| Outcome::failure("signing_failed", d, None))
                })
                .collect()
        }
        Source::SshKeygen(path) => {
            // `ssh-keygen` follows a link and `read_key` refuses one, so both get the resolved path.
            let path = &fs::canonicalize(path).map_err(|e| {
                let detail = format!("cannot read {}: {e}", path.display());
                Outcome::failure("key_invalid", detail, None)
            })?;
            read_key(path, true)?;
            shown
                .iter()
                .map(|plan| {
                    sign_with_ssh_keygen(path, &plan.block.plan_id, plan.text.as_bytes())
                        .map_err(|d| Outcome::failure("signing_failed", d, None))
                })
                .collect()
        }
        Source::Folder(folder) => shown
            .iter()
            .map(|plan| {
                read_signature(&folder.join(format!("{}.plan.sig", plan.block.plan_id)))
                    .map_err(|d| Outcome::failure("signature_unreadable", d, None))
            })
            .collect(),
    }
}

/// `fix approve [--key <file>] [--signer ssh-keygen] [--signatures <folder>] <plan>...`.
///
/// It signs only when standard input is a terminal, and checks that before it asks the gateway.
/// `--signatures` needs no terminal: the person signed on another machine.
pub(crate) fn approve(socket: &Path, plans: &[String], source: &Source, as_json: bool) -> Outcome {
    if !matches!(source, Source::Folder(_)) && !io::stdin().is_terminal() {
        return Outcome::failure(
            "terminal_required",
            "standard input is not a terminal: a person runs this command and types the \
             passphrase or touches the hardware key. To sign on another machine, use fix export \
             and --signatures"
                .into(),
            None,
        );
    }
    let shown = match show_all(socket, plans, "fix approve", as_json) {
        Ok(shown) => shown,
        Err(outcome) => return outcome,
    };
    let signatures = match signatures(source, &shown) {
        Ok(signatures) => signatures,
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
    let shown = match show_all(socket, plans, "fix export", as_json) {
        Ok(shown) => shown,
        Err(outcome) => return outcome,
    };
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
        let recipe = checksum_of(block.step, &block.args, &block.plan_id, block.guard);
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
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_block_gives_its_card() {
        let text = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        let shown = parse_show(&response(&text), "p0123456789abcdef", "fix approve").unwrap();
        let lines = card_lines(&shown);
        assert_eq!(lines[0], "plan: p0123456789abcdef");
        assert_eq!(lines[3], "finding: management-port-public 5432");
        assert_eq!(lines[4], "step: firewall_restrict_port 5432 10.0.0.0/8");
        assert_eq!(
            lines[5],
            format!(
                "what changes: {}",
                StepType::FirewallRestrictPort.description()
            )
        );
        assert_eq!(lines[7], "health checks: ssh_reconnect, tcp_connect 5432");
        assert!(lines[8].starts_with("guard delay: 300 seconds"));
        assert_eq!(
            lines[9],
            format!("not after: {}", format_utc(1_798_000_000).unwrap())
        );
        assert!(lines[11].starts_with("revocation: until "));
    }

    #[test]
    fn a_block_that_does_not_match_is_a_bad_response() {
        let text = String::from_utf8(block().to_bytes().unwrap()).unwrap();
        let mut wrong_sha: Value = serde_json::from_slice(&response(&text)).unwrap();
        wrong_sha["block_sha256"] = json!("0".repeat(64));
        let mut wrong_check: Value = serde_json::from_slice(&response(&text)).unwrap();
        wrong_check["card"]["check"] = json!("ssh-password-login");
        let mut other = block();
        other.plan_id = "p1111111111111111".into();
        let other = String::from_utf8(other.to_bytes().unwrap()).unwrap();
        for (line, id) in [
            (wrong_sha.to_string().into_bytes(), "p0123456789abcdef"),
            (wrong_check.to_string().into_bytes(), "p0123456789abcdef"),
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

    /// The texts of the card are those of this command, so a person would sign a recipe that they did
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
                (&refused, "/error"),
            ] {
                // The unknown health check has the form of a refusal reason.
                if field == "/error" && text == "http_get" {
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
