//! The signed plan of a copy: the block that an approver signs before a server or a backup gives
//! anything to a copy machine, and the one check that says whether a signed block allows a run. "The
//! signed plan" of docs/designs/copies.md gives the form, the limits and the reasons.
//!
//! [`check`] is a pure function: it asks no clock, opens no file and keeps no state. Whether the
//! nonce was used before, how often the plan was read and how many bytes left are for its caller to
//! check.

use crate::batch::decimal;
use crate::parse::approvers::Approver;
use crate::plan_block::{
    PlanError, field_values, format_utc, lower_hex, parse_utc, valid_nonce, valid_target_name,
};
use crate::sshsig::{COPY_NAMESPACE, KeyId, SigError, valid_fingerprint, verify_in};

/// The first line of a block of this version.
pub const FIRST_LINE: &str = "seawall-copy 1";

/// The longest life of a copy in seconds, 7 days.
pub const MAX_LIFETIME: u64 = 7 * 86_400;

/// The most copies for one signature.
pub const MAX_TIMES: u64 = 7;

/// The longest time that `not-after` can be ahead of the caller's clock: 7 days and 5 minutes.
pub const MAX_AHEAD: u64 = 7 * 86_400 + 300;

/// The fields of the block after its first line, in their order.
const FIELDS: [&str; 11] = [
    "target",
    "host-key",
    "copy",
    "source",
    "rules",
    "taker",
    "max-bytes",
    "lifetime",
    "times",
    "not-after",
    "nonce",
];

/// What a plan allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Copies from the live server.
    Live,
    /// Copies from a backup.
    Backup,
    /// Looks, which count what a copy lets out and send no content.
    Look,
}

impl Source {
    /// The word of the block.
    pub fn name(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Backup => "backup",
            Self::Look => "look",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [Self::Live, Self::Backup, Self::Look]
            .into_iter()
            .find(|source| source.name() == name)
    }

    /// Whether a plan for this source can have this number of copies: none for a look, and 1 to
    /// [`MAX_TIMES`] for the others.
    fn allows_times(self, times: u64) -> bool {
        match self {
            Self::Look => times == 0,
            Self::Live | Self::Backup => (1..=MAX_TIMES).contains(&times),
        }
    }
}

/// The block of a copy plan, its fields as values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyBlock {
    /// The target name: [`valid_target_name`].
    pub target: String,
    /// The SHA-256 fingerprint of a host key of the server, as `ssh-keygen -l` prints it.
    pub host_key: String,
    /// The copy id: [`valid_copy_id`].
    pub copy: String,
    /// What the plan allows.
    pub source: Source,
    /// The SHA-256 of the rules for this server, 64 lower-case hexadecimal digits.
    pub rules: String,
    /// The SHA-256 fingerprint of the key of the copy machine.
    pub taker: String,
    /// The most bytes that one copy can take, at least 1.
    pub max_bytes: u64,
    /// The life of a copy in seconds, 1 to [`MAX_LIFETIME`]. A look has the field too and does not
    /// use it.
    pub lifetime: u64,
    /// The number of copies: 0 for a look, 1 to [`MAX_TIMES`] for the other sources.
    pub times: u64,
    /// The plan's expiry, in Unix seconds, written as a UTC time.
    pub not_after: u64,
    /// The nonce: [`valid_nonce`].
    pub nonce: String,
}

impl CopyBlock {
    /// The block's bytes. An error when a field does not have its form, so that no block is written
    /// that [`CopyBlock::parse`] refuses.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PlanError> {
        let text = format!(
            "{FIRST_LINE}\ntarget {}\nhost-key {}\ncopy {}\nsource {}\nrules {}\ntaker {}\nmax-bytes {}\nlifetime {}\ntimes {}\nnot-after {}\nnonce {}\n",
            self.target,
            self.host_key,
            self.copy,
            self.source.name(),
            self.rules,
            self.taker,
            self.max_bytes,
            self.lifetime,
            self.times,
            format_utc(self.not_after)?,
            self.nonce,
        );
        // Parsing the text back checks every field.
        if Self::parse(text.as_bytes())? != *self {
            return Err(PlanError);
        }
        Ok(text.into_bytes())
    }

    /// The block of these bytes, if they have the form exactly: the framing of a plan block, each
    /// field in its form, and `lifetime` and `times` within their limits.
    pub fn parse(bytes: &[u8]) -> Result<Self, PlanError> {
        let [
            target,
            host_key,
            copy,
            source,
            rules,
            taker,
            max_bytes,
            lifetime,
            times,
            not_after,
            nonce,
        ] = field_values(bytes, FIRST_LINE, FIELDS)?;
        let source = Source::from_name(source).ok_or(PlanError)?;
        let max_bytes: u64 = decimal(max_bytes).ok_or(PlanError)?;
        let lifetime: u64 = decimal(lifetime).ok_or(PlanError)?;
        let times: u64 = decimal(times).ok_or(PlanError)?;
        let valid = valid_target_name(target)
            && valid_fingerprint(host_key)
            && valid_copy_id(copy)
            && lower_hex(rules, 64)
            && valid_fingerprint(taker)
            && max_bytes >= 1
            && (1..=MAX_LIFETIME).contains(&lifetime)
            && source.allows_times(times)
            && valid_nonce(nonce);
        if !valid {
            return Err(PlanError);
        }
        Ok(Self {
            target: target.to_string(),
            host_key: host_key.to_string(),
            copy: copy.to_string(),
            source,
            rules: rules.to_string(),
            taker: taker.to_string(),
            max_bytes,
            lifetime,
            times,
            not_after: parse_utc(not_after)?,
            nonce: nonce.to_string(),
        })
    }
}

/// A copy id: `^c-[0-9a-f]{4,32}$`. It holds no `/` and no `.`, so it is safe in a file name.
pub fn valid_copy_id(s: &str) -> bool {
    s.strip_prefix("c-")
        .is_some_and(|digits| (4..=32).contains(&digits.len()) && lower_hex(digits, digits.len()))
}

/// Why a copy plan is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The bytes are not a block of this form, or a limit that the block alone shows is broken.
    PlanMalformed,
    /// The block's `source` is not the run that is asked for.
    PlanMismatch,
    /// The block's `host-key` is none of the host keys of the server.
    HostKeyMismatch,
    /// The block's `taker` is not the enrolled key of the copy machine.
    TakerMismatch,
    /// The block's `rules` is not the checksum of the rules of this run.
    RulesMismatch,
    /// The signature's public key is not enrolled.
    KeyUnknown,
    /// The signature does not verify, or it is for something else than a copy.
    SignatureInvalid,
    /// The clock is past `not-after`, or `not-after` is more than [`MAX_AHEAD`] ahead.
    PlanExpired,
}

impl Reason {
    /// The refusal reason as text.
    pub fn name(self) -> &'static str {
        match self {
            Self::PlanMalformed => PlanError.reason(),
            Self::PlanMismatch => "plan_mismatch",
            Self::HostKeyMismatch => "host_key_mismatch",
            Self::TakerMismatch => "taker_mismatch",
            Self::RulesMismatch => "rules_mismatch",
            Self::KeyUnknown => SigError::KeyUnknown.reason(),
            Self::SignatureInvalid => SigError::SignatureInvalid.reason(),
            Self::PlanExpired => "plan_expired",
        }
    }
}

/// The run that is asked for, and what the caller knows by itself. Nothing in it comes from the
/// block.
#[derive(Debug, Clone, Copy)]
pub struct Run<'a> {
    /// What is asked for.
    pub source: Source,
    /// The fingerprints of the server's own host keys, or for a backup of those in the stream.
    pub host_keys: &'a [String],
    /// The SHA-256 of the rules that this run follows, which the caller computes from the rules.
    pub rules: &'a str,
    /// The fingerprint of the enrolled key of the copy machine.
    pub taker: &'a str,
    /// The enrolled keys of the approvers.
    pub approvers: &'a [Approver],
    /// The clock, in Unix seconds.
    pub now: u64,
}

/// A block that passed [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The block.
    pub block: CopyBlock,
    /// The enrolled id of the key that signed it.
    pub key_id: KeyId,
}

/// Checks a block and the armored signature over it against the run. The checks are in the order of
/// [`Reason`], and the first one that fails gives the reason.
///
/// It does not compare `target` and `copy`. `host-key` binds the server. A caller takes both names
/// from the returned block, or compares them with its request itself.
///
/// A run takes time, so a caller repeats the whole check before each file, with a new clock and the
/// approvers file read again.
pub fn check(block: &[u8], signature: &str, run: &Run<'_>) -> Result<Signed, Reason> {
    let parsed = CopyBlock::parse(block).map_err(|_| Reason::PlanMalformed)?;
    if parsed.source != run.source {
        return Err(Reason::PlanMismatch);
    }
    if !run.host_keys.contains(&parsed.host_key) {
        return Err(Reason::HostKeyMismatch);
    }
    if parsed.taker != run.taker {
        return Err(Reason::TakerMismatch);
    }
    if parsed.rules != run.rules {
        return Err(Reason::RulesMismatch);
    }
    let key_id =
        verify_in(COPY_NAMESPACE, block, signature, run.approvers).map_err(|e| match e {
            SigError::KeyUnknown => Reason::KeyUnknown,
            SigError::SignatureInvalid => Reason::SignatureInvalid,
        })?;
    if run.now > parsed.not_after || parsed.not_after > run.now.saturating_add(MAX_AHEAD) {
        return Err(Reason::PlanExpired);
    }
    Ok(Signed {
        block: parsed,
        key_id,
    })
}
