//! The signed plan of a copy: its exact bytes, its limits at their edges, each refused form, and each
//! reason of the check, with signatures that `signing` builds from a fixed seed.

use protocol::copy_block::{
    CopyBlock, MAX_AHEAD, MAX_LIFETIME, MAX_TIMES, Reason, Run, Signed, Source, check,
};
use protocol::parse::approvers::Approver;
use protocol::plan_block::PlanError;
use protocol::sshsig::{COPY_NAMESPACE, NAMESPACE};

#[path = "common/signing.rs"]
mod signing;

use signing::{approver, blob, ed25519_key, ed25519_signature, signed_data, sk_key};

const HOST_KEY: &str = "SHA256:hostkeyhostkeyhostkeyhostkeyhostkeyhostkeyA";
const TAKER: &str = "SHA256:takerkeytakerkeytakerkeytakerkeytakerkeytaA";
const OTHER_KEY: &str = "SHA256:otherkeyotherkeyotherkeyotherkeyotherkeyotA";
const RULES: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const OTHER_RULES: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

/// The `not-after` time of [`BLOCK`].
const NOT_AFTER: u64 = 1_798_545_600;

const BLOCK: &str = "seawall-copy 1
target web1
host-key SHA256:hostkeyhostkeyhostkeyhostkeyhostkeyhostkeyA
copy c-41d0
source live
rules 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
taker SHA256:takerkeytakerkeytakerkeytakerkeytakerkeytaA
max-bytes 2000000000
lifetime 86400
times 1
not-after 2026-12-29T12:00:00Z
nonce 0123456789abcdef0123456789abcdef
";

type ChangeBlock = fn(&mut CopyBlock);
type ChangeMachine = fn(&mut Machine);

fn block() -> CopyBlock {
    CopyBlock {
        target: "web1".to_string(),
        host_key: HOST_KEY.to_string(),
        copy: "c-41d0".to_string(),
        source: Source::Live,
        rules: RULES.to_string(),
        taker: TAKER.to_string(),
        max_bytes: 2_000_000_000,
        lifetime: 86_400,
        times: 1,
        not_after: NOT_AFTER,
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
    }
}

/// A block for this source, with a number of copies that fits it.
fn block_for(source: Source) -> CopyBlock {
    CopyBlock {
        source,
        times: u64::from(source != Source::Look),
        ..block()
    }
}

/// The seed key's signature over the bytes, made in the namespace.
fn sign(namespace: &str, bytes: &[u8]) -> String {
    let data = signed_data(namespace.as_bytes(), b"", bytes);
    let mut signed = blob(&ed25519_key(), ed25519_signature(&data));
    signed.namespace = namespace.as_bytes().to_vec();
    signed.armored()
}

/// What the machine that checks a plan knows by itself.
struct Machine {
    source: Source,
    host_keys: Vec<String>,
    rules: String,
    taker: String,
    approvers: Vec<Approver>,
    now: u64,
}

impl Machine {
    /// The machine whose run fits the block, an hour before its end.
    fn for_block(block: &CopyBlock) -> Self {
        Self {
            source: block.source,
            host_keys: vec![block.host_key.clone()],
            rules: block.rules.clone(),
            taker: block.taker.clone(),
            approvers: vec![approver("alice", ed25519_key())],
            now: block.not_after - 3600,
        }
    }

    fn check(&self, block: &[u8], signature: &str) -> Result<Signed, &'static str> {
        let run = Run {
            source: self.source,
            host_keys: &self.host_keys,
            rules: &self.rules,
            taker: &self.taker,
            approvers: &self.approvers,
            now: self.now,
        };
        check(block, signature, &run).map_err(Reason::name)
    }
}

#[test]
fn the_block_has_its_exact_bytes() {
    assert_eq!(block().to_bytes().unwrap(), BLOCK.as_bytes());
    assert_eq!(CopyBlock::parse(BLOCK.as_bytes()), Ok(block()));
}

#[test]
fn the_limits_at_their_edges() {
    let cases: [(&str, Source, ChangeBlock); 9] = [
        ("lifetime 1", Source::Live, |b| b.lifetime = 1),
        ("lifetime 604800", Source::Live, |b| b.lifetime = 604_800),
        ("one copy from a backup", Source::Backup, |_| ()),
        ("times 7", Source::Live, |b| b.times = 7),
        ("times 7 from a backup", Source::Backup, |b| b.times = 7),
        ("a look", Source::Look, |_| ()),
        ("max-bytes 1", Source::Live, |b| b.max_bytes = 1),
        ("the largest max-bytes", Source::Live, |b| {
            b.max_bytes = u64::MAX;
        }),
        ("a copy id with 32 digits", Source::Live, |b| {
            b.copy = format!("c-{}", "a".repeat(32));
        }),
    ];
    for (name, source, change) in cases {
        let mut b = block_for(source);
        change(&mut b);
        let bytes = b.to_bytes().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(CopyBlock::parse(&bytes), Ok(b), "{name}");
    }
}

/// Each block has a right signature, so only its form refuses it.
#[test]
fn a_field_out_of_its_form_is_plan_malformed() {
    let long_id = format!("copy c-{}", "a".repeat(33));
    let cases = [
        ("seawall-copy 1", "seawall-plan 2"),
        ("seawall-copy 1", "seawall-copy 2"),
        ("target web1", "target Web1"),
        (
            "host-key SHA256:hostkeyhostkeyhostkeyhostkeyhostkeyhostkeyA",
            "host-key SHA256:hostkey",
        ),
        (
            "taker SHA256:takerkeytakerkeytakerkeytakerkeytakerkeytaA",
            "taker SHA256:takerkey",
        ),
        (
            "rules 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "rules 00112233445566778899aabbccddeeff",
        ),
        ("not-after 2026-12-29T12:00:00Z", "not-after 2026-12-29"),
        (
            "nonce 0123456789abcdef0123456789abcdef",
            "nonce 0123456789abcdef",
        ),
        ("copy c-41d0", "copy 41d0"),
        ("copy c-41d0", "copy c-41d"),
        ("copy c-41d0", long_id.as_str()),
        ("copy c-41d0", "copy c-41/d0"),
        ("source live", "source server"),
        ("max-bytes 2000000000", "max-bytes 0"),
        ("max-bytes 2000000000", "max-bytes 01"),
        ("max-bytes 2000000000", "max-bytes +1"),
        ("max-bytes 2000000000", "max-bytes 18446744073709551616"),
        ("lifetime 86400", "lifetime 0"),
        ("lifetime 86400", "lifetime 604801"),
        ("times 1", "times 0"),
        ("source live\n", "source look\n"),
        ("times 1", "times 8"),
    ];
    let refused = |name: &str, text: &str| {
        let bytes = text.as_bytes();
        assert_eq!(CopyBlock::parse(bytes), Err(PlanError), "{name}");
        assert_eq!(
            Machine::for_block(&block()).check(bytes, &sign(COPY_NAMESPACE, bytes)),
            Err("plan_malformed"),
            "{name}"
        );
    };
    for (line, changed) in cases {
        assert_eq!(BLOCK.matches(line).count(), 1, "{line}");
        refused(changed, &BLOCK.replace(line, changed));
    }
    refused(
        "times 0 for a backup",
        &BLOCK
            .replace("source live", "source backup")
            .replace("times 1", "times 0"),
    );
}

#[test]
fn a_block_out_of_its_form_is_not_written() {
    let mut b = block();
    b.target = "web1\nhost-key x".to_string();
    assert_eq!(b.to_bytes(), Err(PlanError));
}

#[test]
fn a_signed_block_passes() {
    for source in [Source::Live, Source::Backup, Source::Look] {
        let b = block_for(source);
        let bytes = b.to_bytes().unwrap();
        let mut machine = Machine::for_block(&b);
        if source == Source::Live {
            // A server has a host key of each type, and the plan names one of them.
            machine.host_keys.insert(0, OTHER_KEY.to_string());
        }
        machine.approvers.insert(0, approver("bob", sk_key("ssh:")));
        let signed = machine
            .check(&bytes, &sign(COPY_NAMESPACE, &bytes))
            .unwrap();
        assert_eq!(signed.block, b);
        assert_eq!(signed.key_id.as_str(), "alice");
    }
}

/// The machine fits the changed block, so only the signature can refuse it.
#[test]
fn a_signature_covers_each_field() {
    let changes: [(&str, ChangeBlock); 11] = [
        ("target", |b| b.target = "web2".to_string()),
        ("host-key", |b| b.host_key = OTHER_KEY.to_string()),
        ("copy", |b| b.copy = "c-41d1".to_string()),
        ("source", |b| b.source = Source::Backup),
        ("rules", |b| b.rules = OTHER_RULES.to_string()),
        ("taker", |b| b.taker = OTHER_KEY.to_string()),
        ("max-bytes", |b| b.max_bytes += 1),
        ("lifetime", |b| b.lifetime = MAX_LIFETIME),
        ("times", |b| b.times = MAX_TIMES),
        ("not-after", |b| b.not_after += 86_400),
        ("nonce", |b| b.nonce = "f".repeat(32)),
    ];
    let signature = sign(COPY_NAMESPACE, BLOCK.as_bytes());
    for (field, change) in changes {
        let mut b = block();
        change(&mut b);
        let bytes = b.to_bytes().unwrap();
        assert_ne!(bytes, BLOCK.as_bytes(), "{field}");
        assert_eq!(
            Machine::for_block(&b).check(&bytes, &signature),
            Err("signature_invalid"),
            "{field}"
        );
    }
}

#[test]
fn a_run_that_was_not_signed_is_refused() {
    let cases: [(&str, Source, ChangeMachine, &str); 9] = [
        (
            "a look plan for a copy",
            Source::Look,
            |m| m.source = Source::Live,
            "plan_mismatch",
        ),
        (
            "a backup plan on the server",
            Source::Backup,
            |m| m.source = Source::Live,
            "plan_mismatch",
        ),
        (
            "a plan of the server for a backup",
            Source::Live,
            |m| m.source = Source::Backup,
            "plan_mismatch",
        ),
        (
            "another host key",
            Source::Live,
            |m| m.host_keys = vec![OTHER_KEY.to_string()],
            "host_key_mismatch",
        ),
        (
            "no host key",
            Source::Live,
            |m| m.host_keys.clear(),
            "host_key_mismatch",
        ),
        (
            "a foreign taker",
            Source::Live,
            |m| m.taker = OTHER_KEY.to_string(),
            "taker_mismatch",
        ),
        (
            "other rules for a copy",
            Source::Live,
            |m| m.rules = OTHER_RULES.to_string(),
            "rules_mismatch",
        ),
        (
            "other rules for a look",
            Source::Look,
            |m| m.rules = OTHER_RULES.to_string(),
            "rules_mismatch",
        ),
        (
            "a key that is not enrolled",
            Source::Live,
            |m| m.approvers.clear(),
            "key_unknown",
        ),
    ];
    for (name, source, change, reason) in cases {
        let b = block_for(source);
        let bytes = b.to_bytes().unwrap();
        let mut machine = Machine::for_block(&b);
        change(&mut machine);
        assert_eq!(
            machine.check(&bytes, &sign(COPY_NAMESPACE, &bytes)),
            Err(reason),
            "{name}"
        );
    }
}

#[test]
fn a_fix_signature_is_refused_for_a_copy() {
    assert_eq!(
        Machine::for_block(&block()).check(BLOCK.as_bytes(), &sign(NAMESPACE, BLOCK.as_bytes())),
        Err("signature_invalid")
    );
}

#[test]
fn the_end_time_at_its_edges() {
    let signature = sign(COPY_NAMESPACE, BLOCK.as_bytes());
    for (now, passes) in [
        (NOT_AFTER, true),
        (NOT_AFTER + 1, false),
        (NOT_AFTER - MAX_AHEAD, true),
        (NOT_AFTER - MAX_AHEAD - 1, false),
    ] {
        let mut machine = Machine::for_block(&block());
        machine.now = now;
        let result = machine.check(BLOCK.as_bytes(), &signature);
        assert_eq!(result.err(), (!passes).then_some("plan_expired"), "{now}");
    }
}
