//! The checks of a signed plan before `apply`, as "Approver-signed plans" of
//! docs/designs/check_library.md gives them, and the store of the nonces that the helper used.
//!
//! [`check`] reads what `apply` or `apply cancel` got on its standard input: the plan block and the
//! approver's armored `SSHSIG` signature over it. Nothing at all is refused with
//! `signature_missing`, as [`protocol::SIGNED_PLANS_REQUIRED`] says. Anything else must pass every
//! check, in the order of [`REASONS`] up to `plan_expired`. The checks ask the machine through the
//! [`SigEnv`] trait, so they build and run on every host. `apply` then compares the recipe that it
//! is about to carry out with the block and refuses another one with `recipe_mismatch`. [`check_saved`]
//! reads the input that the saved state of a firewall fix kept.
//!
//! On Linux, [`claim_nonce`] creates `<kind folder>/signed/<nonce>`, which refuses a block sent a
//! second time with `plan_replayed`. `apply` claims under the lock of the write modes, as its first
//! change there. Only the two checks that leave the block unused come before it. Two callers claim
//! without the lock and change nothing on the target after it: an `apply` that did not get the lock,
//! and `apply cancel`. [`purge`] removes the nonce files of plans that expired more than a day ago.

use protocol::SIGNED_PLANS_REQUIRED;
use protocol::parse::approvers::{self, ApproversError};
use protocol::plan_block::{LINES, PlanBlock, format_utc};
use protocol::sshsig::{self, BEGIN, END, KeyId, SigError, fingerprint_of_public_key_line};
use protocol::steps::StepType;
use sha2::{Digest, Sha256};

/// The most bytes of the standard input of `apply`: the block and the armored signature.
pub const MAX_INPUT: usize = 8192;

/// The refusal reasons of a signed plan, in the order of the checks.
pub const REASONS: [&str; 10] = [
    "signature_missing",
    "plan_malformed",
    "plan_mismatch",
    "host_key_mismatch",
    "approvers_file_invalid",
    "key_unknown",
    "signature_invalid",
    "plan_expired",
    "recipe_mismatch",
    "plan_replayed",
];

/// The longest time that `not-after` can be ahead of the target's clock: 7 days and 5 minutes.
pub const MAX_AHEAD: u64 = 7 * 86_400 + 300;

/// How long a nonce file stays after the `not-after` time of its plan.
pub const KEEP_NONCE: u64 = 86_400;

/// The folder of the nonce files in the state folder of a kind. A plan id can have this form, so the
/// write modes refuse it and `pending` skips it.
pub const SIGNED_DIR: &str = "signed";

/// The host key files of the target, whose fingerprints a block's `host-key` must match one of.
pub const HOST_KEYS: &str = "/etc/ssh/ssh_host_*_key.pub";

/// The most bytes of one host key file.
pub const MAX_HOST_KEY_FILE: usize = 16 * 1024;

/// The approvers file of the target.
pub const APPROVERS_FILE: &str = "/etc/seawall-target/approvers";

/// Why a signed plan is refused: exit 64 and the line `seawall-helper: refused: <reason>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A block with no signature after it, or no input at all.
    SignatureMissing,
    /// More than [`MAX_INPUT`] bytes, a block that is not of the form, or bytes after the block
    /// that are not one armored signature.
    PlanMalformed,
    /// The block's plan id, step, arguments or guard delay differ from the command line.
    PlanMismatch,
    /// The block's `host-key` is the fingerprint of none of the target's host key files.
    HostKeyMismatch,
    /// The approvers file is invalid.
    ApproversFileInvalid,
    /// The signature's public key is not enrolled.
    KeyUnknown,
    /// The signature does not verify.
    SignatureInvalid,
    /// The target's clock is past `not-after`, or `not-after` is more than [`MAX_AHEAD`] ahead.
    PlanExpired,
    /// The recipe of this helper for the step is not the one that the approver signed. Only `apply`
    /// refuses with it.
    RecipeMismatch,
    /// The block's nonce has a nonce file.
    PlanReplayed,
}

impl Reason {
    /// The reason, one of [`REASONS`].
    pub fn name(self) -> &'static str {
        REASONS[self as usize]
    }
}

/// The words of the `apply` call that the block must match.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// The step type.
    pub step: StepType,
    /// The parameter words of the step.
    pub words: &'a [String],
    /// The plan id.
    pub plan_id: &'a str,
    /// The guard delay in seconds.
    pub delay: Option<u32>,
}

/// A plan block that passed every check before the nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The block.
    pub block: PlanBlock,
    /// The enrolled id of the key that signed it.
    pub key_id: KeyId,
    /// The SHA-256 of the block's bytes, 64 lower-case hexadecimal digits.
    pub block_sha256: String,
}

impl Signed {
    /// The text of the saved state's file `signature`: the nonce, the key id and the block's
    /// SHA-256, one line each.
    pub fn record(&self) -> String {
        format!(
            "nonce {}\nkey {}\nblock-sha256 {}\n",
            self.block.nonce, self.key_id, self.block_sha256
        )
    }
}

/// What the checks need from the machine.
pub trait SigEnv {
    /// The bytes of each host key file, [`HOST_KEYS`]. A file that cannot be read, or is longer
    /// than [`MAX_HOST_KEY_FILE`], is left out.
    fn host_key_files(&self) -> Vec<Vec<u8>>;
    /// The bytes of the approvers file, [`APPROVERS_FILE`], after its file checks: it exists, is
    /// a regular file reached with no link, is owned by root and is writable by root only.
    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError>;
    /// The clock, in Unix seconds.
    fn now(&self) -> u64;
}

/// Checks the standard input of `apply` against the call. `Ok(None)`: the input is empty and the
/// plan runs unsigned, which happens only while [`SIGNED_PLANS_REQUIRED`] is `false`.
pub fn check(input: &[u8], call: &Call<'_>, env: &dyn SigEnv) -> Result<Option<Signed>, Reason> {
    if input.is_empty() {
        return if SIGNED_PLANS_REQUIRED {
            Err(Reason::SignatureMissing)
        } else {
            Ok(None)
        };
    }
    let signed = approved(input, env, |block| matches_call(block, call))?;
    let (now, not_after) = (env.now(), signed.block.not_after);
    if now > not_after || not_after > now.saturating_add(MAX_AHEAD) {
        return Err(Reason::PlanExpired);
    }
    Ok(Some(signed))
}

/// Checks the input that a saved state kept against its plan id and its step, for `confirm`. Every check of
/// [`check`] but two: a `confirm` can come after `not-after`, and it has no guard delay to compare.
pub fn check_saved(
    input: &[u8],
    plan_id: &str,
    step: StepType,
    words: &[String],
    env: &dyn SigEnv,
) -> Result<(), Reason> {
    let is_the_step =
        |block: &PlanBlock| block.plan_id == plan_id && block.step == step && block.args == words;
    approved(input, env, is_the_step).map(drop)
}

/// The checks that need no clock: the form, the plan that `matches` looks at, the host key, the enrolled key
/// and the signature.
fn approved(
    input: &[u8],
    env: &dyn SigEnv,
    matches: impl Fn(&PlanBlock) -> bool,
) -> Result<Signed, Reason> {
    if input.len() > MAX_INPUT {
        return Err(Reason::PlanMalformed);
    }
    let (block_bytes, rest) = split_block(input).ok_or(Reason::PlanMalformed)?;
    let block = PlanBlock::parse(block_bytes).map_err(|_| Reason::PlanMalformed)?;
    if rest.is_empty() {
        return Err(Reason::SignatureMissing);
    }
    let signature = armored(rest).ok_or(Reason::PlanMalformed)?;
    if !matches(&block) {
        return Err(Reason::PlanMismatch);
    }
    let host_key = env
        .host_key_files()
        .iter()
        .filter_map(|bytes| std::str::from_utf8(bytes).ok())
        .filter_map(fingerprint_of_public_key_line)
        .any(|fingerprint| fingerprint == block.host_key);
    if !host_key {
        return Err(Reason::HostKeyMismatch);
    }
    let enrolled = env
        .approvers_file()
        .and_then(|bytes| approvers::parse(&bytes))
        .map_err(|_| Reason::ApproversFileInvalid)?;
    let key_id = sshsig::verify(block_bytes, signature, &enrolled.keys).map_err(|e| match e {
        SigError::KeyUnknown => Reason::KeyUnknown,
        SigError::SignatureInvalid => Reason::SignatureInvalid,
    })?;
    Ok(Signed {
        block_sha256: hex(&Sha256::digest(block_bytes)),
        block,
        key_id,
    })
}

/// The first [`LINES`] lines of the input, and the bytes after them. `None` when the input has fewer
/// line feeds.
fn split_block(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = input
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c == b'\n')
        .nth(LINES - 1)
        .map(|(i, _)| i + 1)?;
    Some(input.split_at(end))
}

/// The armored signature, if the bytes are one: UTF-8, the line [`BEGIN`] first, the line [`END`]
/// and one line feed last, and neither line between. `sshsig::verify` checks the lines between.
fn armored(rest: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(rest).ok()?;
    let body = text
        .strip_prefix(BEGIN)?
        .strip_prefix('\n')?
        .strip_suffix('\n')?
        .strip_suffix(END)?;
    (!body.contains(BEGIN) && !body.contains(END)).then_some(text)
}

/// Whether the block names the call's plan id, step type, words and guard delay.
fn matches_call(block: &PlanBlock, call: &Call<'_>) -> bool {
    block.plan_id == call.plan_id
        && block.step == call.step
        && block.args == call.words
        && block.guard == call.delay.map(u64::from)
}

/// Lower-case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The text of a nonce file: the line `not-after <UTC time>`.
pub fn nonce_text(not_after: u64) -> String {
    // The block's not-after came from parse_utc, so format_utc does not fail.
    format!("not-after {}\n", format_utc(not_after).unwrap_or_default())
}

/// The `not-after` time of a nonce file's text, if it has the form of [`nonce_text`].
pub fn nonce_not_after(text: &str) -> Option<u64> {
    let time = text.strip_suffix('\n')?.strip_prefix("not-after ")?;
    protocol::plan_block::parse_utc(time).ok()
}

#[cfg(target_os = "linux")]
pub use linux::{ClaimError, RealSigEnv, claim_nonce, purge, read_approvers};

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use protocol::facts::MAX_OUTPUT;
    use protocol::parse::approvers::ApproversError;

    use super::{
        APPROVERS_FILE, HOST_KEYS, KEEP_NONCE, MAX_HOST_KEY_FILE, SIGNED_DIR, SigEnv, Signed,
        nonce_not_after, nonce_text,
    };
    use crate::fsops::{self, FsError, OwnedFileError};

    /// The machine the helper runs on.
    pub struct RealSigEnv;

    impl SigEnv for RealSigEnv {
        fn host_key_files(&self) -> Vec<Vec<u8>> {
            fsops::glob(HOST_KEYS)
                .iter()
                .filter_map(|path| fsops::read_no_follow_max(path, MAX_HOST_KEY_FILE).ok())
                .filter(|bytes| bytes.len() <= MAX_HOST_KEY_FILE)
                .collect()
        }

        fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
            read_approvers(Path::new(APPROVERS_FILE), 0)
        }

        fn now(&self) -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        }
    }

    /// The approvers file's bytes after its file checks, with the reason of a failed check. The
    /// fact `approver_keys` and the checks of `apply` both read it this way. A read error that is
    /// none of the checks counts as `not_regular`.
    pub fn read_approvers(path: &Path, owner: u32) -> Result<Vec<u8>, ApproversError> {
        fsops::read_owned_file(path, owner, MAX_OUTPUT).map_err(|e| match e {
            OwnedFileError::Missing => ApproversError::Missing,
            OwnedFileError::NotRegular | OwnedFileError::Io(_) => ApproversError::NotRegular,
            OwnedFileError::BadOwner => ApproversError::BadOwner,
            OwnedFileError::BadMode => ApproversError::BadMode,
        })
    }

    /// Why [`claim_nonce`] failed.
    #[derive(Debug)]
    pub enum ClaimError {
        /// The nonce file exists: `plan_replayed`.
        Replayed,
        /// The folder or the file cannot be created or cannot reach the disk. The reason, for exit 1.
        Cannot(String),
    }

    /// Creates the nonce file `<kind_dir>/signed/<nonce>` with `O_EXCL`, holding the block's
    /// `not-after`, and the folder `signed` (mode 0700) when it is absent. `kind_dir` is the folder
    /// of the kind that the block's step has, in the state folder. The file and the names of the file,
    /// of `signed`, of the kind folder and of the state folder are on the disk when it returns, so a
    /// power loss after it does not let the same block run again. When the file cannot be written
    /// or synced, the claim fails and the file stays, so the block is used and nothing is changed.
    /// The caller holds the lock of the write modes, or changes nothing after the claim: an `apply`
    /// that did not get the lock, and `apply cancel`. `O_EXCL` decides between two runs.
    pub fn claim_nonce(kind_dir: &Path, signed: &Signed) -> Result<(), ClaimError> {
        let dir = kind_dir.join(SIGNED_DIR);
        if !fsops::is_dir_no_follow(&dir)
            && fsops::make_private_dir(&dir).is_err()
            && !fsops::is_dir_no_follow(&dir)
        {
            return Err(ClaimError::Cannot(format!(
                "cannot create {}",
                dir.display()
            )));
        }
        let file = dir.join(&signed.block.nonce);
        let cannot = |what: &str| ClaimError::Cannot(format!("cannot {what} {}", file.display()));
        let mut created = match fsops::create_new(&file) {
            Ok(created) => created,
            Err(FsError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ClaimError::Replayed);
            }
            Err(_) => return Err(cannot("create")),
        };
        // From here on the file is there, so the block is used.
        fsops::fill(&mut created, nonce_text(signed.block.not_after).as_bytes())
            .map_err(|_| cannot("write"))?;
        fsops::sync_file(&file)
            .and_then(|()| fsops::sync_dir(&dir))
            // The kind folder, the state folder and the parent of that.
            .and_then(|()| kind_dir.ancestors().take(3).try_for_each(fsops::sync_dir))
            .map_err(|_| cannot("sync"))
    }

    /// Removes the nonce files of one kind whose `not-after` passed more than [`KEEP_NONCE`] seconds
    /// before `now`. A file that cannot be read or parsed stays, such as one that a power loss cut,
    /// and so does every file when the folder cannot be listed. No sync follows: a file that comes
    /// back refuses a block that has expired anyway.
    pub fn purge(kind_dir: &Path, now: u64) {
        let dir = kind_dir.join(SIGNED_DIR);
        let Ok(names) = fsops::list_names(&dir) else {
            return;
        };
        for name in names {
            let file = dir.join(&name);
            let Some(not_after) = fsops::read_text(&file)
                .ok()
                .and_then(|text| nonce_not_after(&format!("{text}\n")))
            else {
                continue;
            };
            if now > not_after.saturating_add(KEEP_NONCE) {
                let _ = fsops::remove_file(&file);
            }
        }
    }
}

/// Signed blocks for the unit tests, from fixed Ed25519 seeds: the test keys are made at run
/// time, and no test reads a real key.
#[cfg(test)]
pub(crate) mod testing {
    use ed25519_dalek::{Signer, SigningKey};
    use protocol::plan_block::{Finding, PlanBlock};
    use protocol::recipe::checksum_of;
    use protocol::release::Family;
    use protocol::sshsig::{BEGIN, END, HASH, NAMESPACE, PublicKey, SK_SSH_ED25519, SSH_ED25519};
    use protocol::steps::StepType;
    use sha2::{Digest, Sha256, Sha512};

    /// The seed of the enrolled approver key.
    pub const APPROVER: u8 = 7;
    /// The seed of the target's host key.
    pub const HOST: u8 = 3;
    /// The clock of the tests: 2025-12-19T09:30:00Z.
    pub const NOW: u64 = 1_766_136_600;

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// The public key of the seed.
    pub fn public(seed: u8) -> PublicKey {
        PublicKey::Ed25519(key(seed).verifying_key().to_bytes())
    }

    /// The application string of the emulated hardware keys.
    const APPLICATION: &str = "ssh:";

    /// The emulated hardware key of the seed.
    pub fn hardware(seed: u8) -> PublicKey {
        PublicKey::SkEd25519 {
            key: key(seed).verifying_key().to_bytes(),
            application: APPLICATION.to_string(),
        }
    }

    /// `sk-ssh-ed25519@openssh.com <base64>`, the key part of a public key line.
    pub fn hardware_line(seed: u8) -> String {
        format!("{SK_SSH_ED25519} {}", base64(&hardware(seed).to_blob()))
    }

    /// Standard base64 with padding.
    pub fn base64(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut acc = 0u32;
            for (i, &b) in chunk.iter().enumerate() {
                acc |= u32::from(b) << (16 - 8 * i);
            }
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// `ssh-ed25519 <base64>`, the key part of a public key line.
    pub fn public_line(seed: u8) -> String {
        format!("{SSH_ED25519} {}", base64(&public(seed).to_blob()))
    }

    /// An approvers file that enrolls the seed's key as `id`.
    pub fn approvers(id: &str, seed: u8) -> Vec<u8> {
        format!("# test\n{id} {} test-key\n", public_line(seed)).into_bytes()
    }

    /// A host key file of the seed's key.
    pub fn host_key_file(seed: u8) -> Vec<u8> {
        format!("{} root@test\n", public_line(seed)).into_bytes()
    }

    /// A block for the plan `p1` of `ssh_disable_password_login` with the guard delay, valid for
    /// an hour from [`NOW`] on the host key of [`HOST`].
    pub fn block(guard: Option<u64>) -> PlanBlock {
        with_recipe(PlanBlock {
            target: "web-1".to_string(),
            host_key: public(HOST).fingerprint(),
            plan_id: "p1".to_string(),
            finding: Finding {
                check: "ssh-password-login".to_string(),
                item: None,
            },
            step: StepType::SshDisablePasswordLogin,
            args: Vec::new(),
            guard,
            recipe: String::new(),
            not_after: NOW + 3600,
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
        })
    }

    /// The block with the checksum of the recipe of its step, words, plan id and guard delay.
    pub fn with_recipe(block: PlanBlock) -> PlanBlock {
        let recipe = checksum_of(
            block.step,
            &block.args,
            &block.plan_id,
            block.guard,
            Family::Debian,
        )
        .expect("a step with a recipe");
        PlanBlock { recipe, ..block }
    }

    fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend_from_slice(bytes);
    }

    /// The data that a signature over the bytes signs, in the plan namespace.
    fn signed_data(bytes: &[u8]) -> Vec<u8> {
        let mut data = b"SSHSIG".to_vec();
        put_string(&mut data, NAMESPACE.as_bytes());
        put_string(&mut data, b"");
        put_string(&mut data, HASH.as_bytes());
        put_string(&mut data, &Sha512::digest(bytes));
        data
    }

    /// The armored `SSHSIG` signature of the seed's key over the bytes, in the plan namespace.
    pub fn sign(bytes: &[u8], seed: u8) -> String {
        let mut signature = Vec::new();
        put_string(&mut signature, SSH_ED25519.as_bytes());
        put_string(
            &mut signature,
            &key(seed).sign(&signed_data(bytes)).to_bytes(),
        );
        armor(&public(seed), &signature)
    }

    /// The armored signature of the emulated hardware key of the seed, with these flags: `0x01`
    /// says that the key was touched.
    pub fn sign_hardware(bytes: &[u8], seed: u8, flags: u8) -> String {
        let counter = 1u32.to_be_bytes();
        let mut message = Sha256::digest(APPLICATION).to_vec();
        message.push(flags);
        message.extend_from_slice(&counter);
        message.extend_from_slice(&Sha256::digest(signed_data(bytes)));
        let mut signature = Vec::new();
        put_string(&mut signature, SK_SSH_ED25519.as_bytes());
        put_string(&mut signature, &key(seed).sign(&message).to_bytes());
        signature.push(flags);
        signature.extend_from_slice(&counter);
        armor(&hardware(seed), &signature)
    }

    /// The armor of an `SSHSIG` blob with the public key and the signature blob.
    fn armor(public: &PublicKey, signature: &[u8]) -> String {
        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut blob, &public.to_blob());
        put_string(&mut blob, NAMESPACE.as_bytes());
        put_string(&mut blob, b"");
        put_string(&mut blob, HASH.as_bytes());
        put_string(&mut blob, signature);
        let b64 = base64(&blob);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(70)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"))
    }

    /// The standard input of a signed `apply`: the block's bytes and the seed's signature.
    pub fn input(block: &PlanBlock, seed: u8) -> Vec<u8> {
        let bytes = block.to_bytes().unwrap();
        let mut input = bytes.clone();
        input.extend_from_slice(sign(&bytes, seed).as_bytes());
        input
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{self, APPROVER, HOST, NOW, block, input};
    use super::*;

    struct Env {
        hosts: Vec<Vec<u8>>,
        approvers: Result<Vec<u8>, ApproversError>,
        now: u64,
    }

    impl Env {
        fn new() -> Self {
            Self {
                hosts: vec![
                    b"garbage\n".to_vec(),
                    testing::host_key_file(HOST + 1),
                    testing::host_key_file(HOST),
                ],
                approvers: Ok(testing::approvers("alice", APPROVER)),
                now: NOW,
            }
        }
    }

    impl SigEnv for Env {
        fn host_key_files(&self) -> Vec<Vec<u8>> {
            self.hosts.clone()
        }

        fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
            self.approvers.clone()
        }

        fn now(&self) -> u64 {
            self.now
        }
    }

    const NO_WORDS: &[String] = &[];

    fn call(delay: Option<u32>) -> Call<'static> {
        Call {
            step: StepType::SshDisablePasswordLogin,
            words: NO_WORDS,
            plan_id: "p1",
            delay,
        }
    }

    fn reason(input: &[u8], call: &Call<'_>, env: &Env) -> &'static str {
        match check(input, call, env) {
            Err(reason) => reason.name(),
            Ok(signed) => panic!("accepted: {signed:?}"),
        }
    }

    #[test]
    fn the_reasons_are_the_designs() {
        assert_eq!(
            REASONS,
            [
                "signature_missing",
                "plan_malformed",
                "plan_mismatch",
                "host_key_mismatch",
                "approvers_file_invalid",
                "key_unknown",
                "signature_invalid",
                "plan_expired",
                "recipe_mismatch",
                "plan_replayed",
            ]
        );
        assert_eq!(Reason::SignatureMissing.name(), "signature_missing");
        assert_eq!(Reason::PlanReplayed.name(), "plan_replayed");
        assert_eq!(MAX_INPUT, 8192);
        assert_eq!(MAX_AHEAD, 605_100);
    }

    #[test]
    fn a_signed_block_passes() {
        let env = Env::new();
        let b = block(Some(300));
        let signed = check(&input(&b, APPROVER), &call(Some(300)), &env)
            .unwrap()
            .unwrap();
        assert_eq!(signed.block, b);
        assert_eq!(signed.key_id.as_str(), "alice");
        assert_eq!(
            signed.block_sha256,
            hex(&Sha256::digest(b.to_bytes().unwrap()))
        );
        assert_eq!(signed.block_sha256.len(), 64);
        assert_eq!(
            signed.record(),
            format!(
                "nonce 0123456789abcdef0123456789abcdef\nkey alice\nblock-sha256 {}\n",
                signed.block_sha256
            )
        );
        // A step with words and no guard delay.
        let words = ["22".to_string(), "10.0.0.0/8".to_string()];
        let fw = PlanBlock {
            step: StepType::FirewallRestrictPort,
            args: words.to_vec(),
            ..block(None)
        };
        let fw_call = Call {
            step: StepType::FirewallRestrictPort,
            words: &words,
            plan_id: "p1",
            delay: None,
        };
        assert!(
            check(&input(&fw, APPROVER), &fw_call, &env)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn no_input_is_signature_missing() {
        assert_eq!(reason(b"", &call(None), &Env::new()), "signature_missing");
        assert_eq!(
            reason(b"", &call(Some(300)), &Env::new()),
            "signature_missing"
        );
    }

    #[test]
    fn a_bad_form_is_plan_malformed_or_signature_missing() {
        let env = Env::new();
        let c = call(Some(300));
        let b = block(Some(300));
        let bytes = b.to_bytes().unwrap();
        let good = input(&b, APPROVER);
        let sig = testing::sign(&bytes, APPROVER);
        // A valid block with nothing after it.
        assert_eq!(reason(&bytes, &c, &env), "signature_missing");
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("one byte too many", {
                let mut long = good.clone();
                long.resize(MAX_INPUT + 1, b'\n');
                long
            }),
            (
                "a line too few",
                bytes[..bytes.len() - 1]
                    .split(|&c| c == b'\n')
                    .take(LINES - 1)
                    .collect::<Vec<_>>()
                    .join(&b'\n'),
            ),
            (
                "a changed first line",
                [b"seawall-plan 1".as_slice(), &good[14..]].concat(),
            ),
            (
                "a signature line",
                [bytes.as_slice(), b"signature alice\n", sig.as_bytes()].concat(),
            ),
            ("no final line feed", good[..good.len() - 1].to_vec()),
            ("a byte after the armor", [good.as_slice(), b"x"].concat()),
            ("two signatures", [good.as_slice(), sig.as_bytes()].concat()),
            (
                "a carriage return",
                good.iter()
                    .flat_map(|&c| if c == b'\n' { vec![b'\r', c] } else { vec![c] })
                    .collect(),
            ),
            (
                "not UTF-8",
                [bytes.as_slice(), &[0xff], sig.as_bytes()].concat(),
            ),
        ];
        cases.push(("garbage", b"hello\n".to_vec()));
        for (name, bad) in cases {
            assert_eq!(reason(&bad, &c, &env), "plan_malformed", "{name}");
        }
        // The whole input at its limit is read.
        assert!(good.len() < MAX_INPUT);
    }

    #[test]
    fn a_block_for_another_call_is_plan_mismatch() {
        let env = Env::new();
        let b = block(Some(300));
        let signed = input(&b, APPROVER);
        let words = ["admin".to_string()];
        let calls = [
            call(None),
            call(Some(301)),
            Call {
                plan_id: "p2",
                ..call(Some(300))
            },
            Call {
                step: StepType::AccountLock,
                words: &words,
                ..call(Some(300))
            },
        ];
        for c in &calls {
            assert_eq!(reason(&signed, c, &env), "plan_mismatch", "{c:?}");
        }
        let unguarded = input(&block(None), APPROVER);
        assert_eq!(reason(&unguarded, &call(Some(300)), &env), "plan_mismatch");
    }

    #[test]
    fn the_checks_after_the_form() {
        let c = call(Some(300));
        let b = block(Some(300));
        let signed = input(&b, APPROVER);

        let mut env = Env::new();
        env.hosts = vec![testing::host_key_file(HOST + 1)];
        assert_eq!(reason(&signed, &c, &env), "host_key_mismatch");
        env.hosts = Vec::new();
        assert_eq!(reason(&signed, &c, &env), "host_key_mismatch");

        for approvers in [
            Err(ApproversError::Missing),
            Err(ApproversError::BadMode),
            Ok(b"alice\n".to_vec()),
        ] {
            let mut env = Env::new();
            env.approvers = approvers;
            assert_eq!(reason(&signed, &c, &env), "approvers_file_invalid");
        }

        let mut env = Env::new();
        env.approvers = Ok(testing::approvers("bob", APPROVER + 1));
        assert_eq!(reason(&signed, &c, &env), "key_unknown");
        // No key enrolled at all.
        env.approvers = Ok(Vec::new());
        assert_eq!(reason(&signed, &c, &env), "key_unknown");

        let env = Env::new();
        // A signature over another block, and an armor whose body is no SSHSIG.
        let other = PlanBlock {
            nonce: "f".repeat(32),
            ..b.clone()
        };
        let bytes = b.to_bytes().unwrap();
        let wrong = [
            bytes.as_slice(),
            testing::sign(&other.to_bytes().unwrap(), APPROVER).as_bytes(),
        ]
        .concat();
        assert_eq!(reason(&wrong, &c, &env), "signature_invalid");
        let empty_armor = [
            bytes.as_slice(),
            format!("{BEGIN}\nAAAA\n{END}\n").as_bytes(),
        ]
        .concat();
        assert_eq!(reason(&empty_armor, &c, &env), "signature_invalid");
    }

    #[test]
    fn a_target_with_hardware_keys_only() {
        const TOUCHED: u8 = 0x01;
        const HARDWARE: u8 = APPROVER + 1;
        let c = call(Some(300));
        let b = block(Some(300));
        let bytes = b.to_bytes().unwrap();
        let by_hardware = |flags: u8| {
            let signature = testing::sign_hardware(&bytes, HARDWARE, flags);
            [bytes.as_slice(), signature.as_bytes()].concat()
        };
        let list = format!(
            "hardware-keys-only\nfido {}\n",
            testing::hardware_line(HARDWARE)
        );
        let mut env = Env::new();
        env.approvers = Ok(list.clone().into_bytes());
        let signed = check(&by_hardware(TOUCHED), &c, &env).unwrap().unwrap();
        assert_eq!(signed.key_id.as_str(), "fido");
        // Without the touch flag, and with the flag of user verification alone.
        assert_eq!(reason(&by_hardware(0x00), &c, &env), "signature_invalid");
        assert_eq!(reason(&by_hardware(0x04), &c, &env), "signature_invalid");
        // A file key's signature, made here and not by `seawall`.
        let by_file = input(&b, APPROVER);
        assert_eq!(reason(&by_file, &c, &env), "key_unknown");
        // Somebody listed the file key: every plan is refused, the hardware key's too.
        env.approvers =
            Ok(format!("{list}alice {}\n", testing::public_line(APPROVER)).into_bytes());
        assert_eq!(reason(&by_file, &c, &env), "approvers_file_invalid");
        assert_eq!(
            reason(&by_hardware(TOUCHED), &c, &env),
            "approvers_file_invalid"
        );
    }

    #[test]
    fn the_expiry() {
        let c = call(Some(300));
        let b = block(Some(300));
        let signed = input(&b, APPROVER);
        let at = |now: u64| {
            let mut env = Env::new();
            env.now = now;
            check(&signed, &c, &env).map(|s| s.is_some())
        };
        assert_eq!(at(b.not_after), Ok(true));
        assert_eq!(at(b.not_after + 1), Err(Reason::PlanExpired));
        assert_eq!(at(b.not_after - MAX_AHEAD), Ok(true));
        assert_eq!(at(b.not_after - MAX_AHEAD - 1), Err(Reason::PlanExpired));
    }

    #[test]
    fn the_nonce_text() {
        assert_eq!(nonce_text(NOW), "not-after 2025-12-19T09:30:00Z\n");
        assert_eq!(nonce_not_after(&nonce_text(NOW)), Some(NOW));
        for bad in [
            "",
            "not-after 2025-12-19T09:30:00Z",
            "not-after x\n",
            "nonce 1\n",
        ] {
            assert_eq!(nonce_not_after(bad), None, "{bad:?}");
        }
    }
}
