//! The argument of `approver_keys`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use ed25519_dalek::SigningKey;
use protocol::facts::{Fact, MAX_OUTPUT};
use protocol::parse::approvers::{self, ApproversError, ApproversFile};
use protocol::sshsig::PublicKey;

use common::{fixture, takes_no_argument};

#[test]
fn arguments() {
    takes_no_argument(Fact::ApproverKeys);
}

/// The approvers file: the fixtures made from the committed public keys of tests/fixtures/sshsig/.
#[test]
fn fixtures_approvers() {
    let list = approvers::parse(fixture("approvers", "two-keys").as_bytes()).unwrap();
    let ids: Vec<&str> = list.keys.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["alice", "bob"]);
    let fingerprint = |name: &str| {
        let printed = fixture("sshsig", &format!("{name}.fingerprint"));
        printed.split(' ').nth(1).unwrap().to_string()
    };
    let value = approvers::approver_keys_value(&list);
    assert_eq!(
        value,
        format!(
            "alice {}\nbob {}",
            fingerprint("approver"),
            fingerprint("second")
        )
    );
    assert!(Fact::ApproverKeys.can_print(&value));

    let none = approvers::parse(fixture("approvers", "comments-only").as_bytes()).unwrap();
    assert_eq!(none, ApproversFile::default());
    assert_eq!(approvers::approver_keys_value(&none), "none");
    assert_eq!(approvers::parse(b""), Ok(ApproversFile::default()));

    assert_eq!(
        approvers::parse(fixture("approvers", "rsa-key").as_bytes()),
        Err(ApproversError::BadLine)
    );
}

/// An OpenSSH public key blob, base64 with padding.
fn key_blob(key_type: &str, key: &[u8], application: Option<&str>) -> Vec<u8> {
    let mut blob = Vec::new();
    let mut put = |bytes: &[u8]| {
        blob.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        blob.extend_from_slice(bytes);
    };
    put(key_type.as_bytes());
    put(key);
    if let Some(application) = application {
        put(application.as_bytes());
    }
    blob
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

/// The Ed25519 public key of the secret key `[n; 32]`, a point on the curve.
fn point(n: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
}

/// A key line for the key [`point`] of `n`.
fn key_line(id: &str, n: u8) -> String {
    format!(
        "{id} ssh-ed25519 {}",
        base64(&key_blob("ssh-ed25519", &point(n), None))
    )
}

#[test]
fn approvers_lines() {
    let sk = base64(&key_blob(
        "sk-ssh-ed25519@openssh.com",
        &point(9),
        Some("ssh:"),
    ));
    let good = [
        format!("{}\n", key_line("a", 1)),
        format!("{} a comment with spaces\n", key_line("a", 1)),
        format!("{}  a comment that starts with a space\n", key_line("a", 1)),
        format!("#\n# x y\n{}\n", key_line("a-0", 1)),
        format!("fido sk-ssh-ed25519@openssh.com {sk} yubikey\n"),
    ];
    for text in &good {
        let list = approvers::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text:?}: {e:?}"));
        assert_eq!(list.keys.len(), 1, "{text:?}");
        assert!(!list.hardware_keys_only, "{text:?}");
    }
    let fido = approvers::parse(good[4].as_bytes()).unwrap();
    assert_eq!(
        fido.keys[0].key,
        PublicKey::SkEd25519 {
            key: point(9),
            application: "ssh:".to_string()
        }
    );

    let b64 = base64(&key_blob("ssh-ed25519", &point(1), None));
    let mut trailing = key_blob("ssh-ed25519", &point(1), None);
    // 32 bytes that are not an Ed25519 point: no signature could verify with them.
    let not_a_point = [2; 32];
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&not_a_point).is_err());
    trailing.push(0);
    let bad = [
        key_line("a", 1),
        format!("{}\n\n", key_line("a", 1)),
        "\n".to_string(),
        format!(" {}\n", key_line("a", 1)),
        format!("{} \n", key_line("a", 1)),
        format!("a  ssh-ed25519 {b64}\n"),
        "a ssh-ed25519\n".to_string(),
        format!("A ssh-ed25519 {b64}\n"),
        format!("-a ssh-ed25519 {b64}\n"),
        format!("{} ssh-ed25519 {b64}\n", "a".repeat(33)),
        format!("a ssh-ed25519 {b64}\r\n"),
        format!("a ssh-ed25519 {b64}\tcomment\n"),
        format!("a ssh-ed25519 {b64} caf\u{e9}\n"),
        format!("a ssh-rsa {b64}\n"),
        format!("a ssh-ed25519 {}\n", &b64[..b64.len() - 4]),
        format!("a ssh-ed25519 {b64}=\n"),
        // The type of the line differs from the type inside the blob.
        format!("a sk-ssh-ed25519@openssh.com {b64}\n"),
        format!("fido ssh-ed25519 {sk}\n"),
        // A trailing byte in the blob.
        format!("a ssh-ed25519 {}\n", base64(&trailing)),
        // A key that is not a point.
        format!(
            "a ssh-ed25519 {}\n",
            base64(&key_blob("ssh-ed25519", &not_a_point, None))
        ),
    ];
    for text in &bad {
        assert_eq!(
            approvers::parse(text.as_bytes()),
            Err(ApproversError::BadLine),
            "{text:?}"
        );
    }
}

/// A key line for a hardware key made from [`point`] of `n`.
fn sk_line(id: &str, n: u8) -> String {
    let blob = key_blob("sk-ssh-ed25519@openssh.com", &point(n), Some("ssh:"));
    format!("{id} sk-ssh-ed25519@openssh.com {}", base64(&blob))
}

/// The line `hardware-keys-only`: its places in the file, its form, and the keys next to it.
#[test]
fn approvers_hardware_keys_only() {
    const LINE: &str = approvers::HARDWARE_KEYS_ONLY;
    let (a, b) = (sk_line("a", 1), sk_line("b", 2));
    for text in [
        format!("{LINE}\n{a}\n{b}\n"),
        format!("{a}\n{LINE}\n{b}\n"),
        format!("{a}\n{b}\n{LINE}\n"),
        format!("# x\n{LINE}\n# y\n{a}\n{b}\n"),
    ] {
        let file = approvers::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text:?}: {e:?}"));
        assert!(file.hardware_keys_only, "{text:?}");
        assert_eq!(file.keys.len(), 2, "{text:?}");
        let value = approvers::approver_keys_value(&file);
        assert_eq!(
            value,
            format!(
                "{LINE}\na {}\nb {}",
                file.keys[0].key.fingerprint(),
                file.keys[1].key.fingerprint()
            )
        );
        assert!(Fact::ApproverKeys.can_print(&value), "{value:?}");
    }
    // The line alone: no key, so the value is `none`.
    let alone = approvers::parse(format!("{LINE}\n").as_bytes()).unwrap();
    assert!(alone.hardware_keys_only && alone.keys.is_empty());
    assert_eq!(approvers::approver_keys_value(&alone), "none");
    // Without the line, a hardware key and a file key stand side by side, and a comment with the
    // text is a comment.
    let mixed = format!("# {LINE}\n{a}\n{}\n", key_line("c", 3));
    let mixed = approvers::parse(mixed.as_bytes()).unwrap();
    assert!(!mixed.hardware_keys_only);
    assert_eq!(mixed.keys.len(), 2);

    for text in [
        format!("{LINE}\n{LINE}\n{a}\n"),
        format!("{LINE}\n{a}\n{LINE}\n"),
        format!("{LINE} \n{a}\n"),
        format!(" {LINE}\n{a}\n"),
        format!("{LINE} yes\n{a}\n"),
        format!("Hardware-Keys-Only\n{a}\n"),
        // Cut in place: the last line has no line feed.
        format!("{a}\n{LINE}"),
        format!("{LINE}\n{}", &a[..a.len() - 5]),
    ] {
        assert_eq!(
            approvers::parse(text.as_bytes()),
            Err(ApproversError::BadLine),
            "{text:?}"
        );
    }
    let file_key = key_line("c", 3);
    for text in [
        format!("{LINE}\n{file_key}\n"),
        format!("{file_key}\n{LINE}\n"),
        format!("{LINE}\n{a}\n{file_key}\n{b}\n"),
        format!("{file_key}\n{a}\n{LINE}\n"),
    ] {
        assert_eq!(
            approvers::parse(text.as_bytes()),
            Err(ApproversError::FileKey),
            "{text:?}"
        );
    }
}

/// `hardware-keys-only` is also a legal key id, and a key line with it is not the choice.
#[test]
fn approvers_key_id_hardware_keys_only() {
    let line = key_line(approvers::HARDWARE_KEYS_ONLY, 1);
    let file = approvers::parse(format!("{line}\n").as_bytes()).unwrap();
    assert!(!file.hardware_keys_only);
    let value = approvers::approver_keys_value(&file);
    assert!(value.starts_with("hardware-keys-only SHA256:"), "{value:?}");
    assert!(Fact::ApproverKeys.can_print(&value), "{value:?}");
}

/// The key id `invalid` is legal, and the value it gives passes the shared form check.
#[test]
fn approvers_key_id_invalid() {
    for text in [
        format!("{}\n", key_line("invalid", 1)),
        format!("{}\n{}\n", key_line("invalid", 1), key_line("bob", 2)),
    ] {
        let list = approvers::parse(text.as_bytes()).unwrap();
        let value = approvers::approver_keys_value(&list);
        assert!(value.starts_with("invalid SHA256:"), "{value:?}");
        assert!(Fact::ApproverKeys.can_print(&value), "{value:?}");
    }
}

#[test]
fn approvers_limits_and_repeats() {
    let lines = |n: u8| -> String {
        (0..n)
            .map(|i| format!("{}\n", key_line(&format!("k{i}"), i)))
            .collect()
    };
    let list = approvers::parse(format!("# 64 keys\n{}", lines(64)).as_bytes()).unwrap();
    assert_eq!(list.keys.len(), 64);
    let value = approvers::approver_keys_value(&list);
    assert_eq!(value.lines().count(), 64);
    assert!(Fact::ApproverKeys.can_print(&value));
    assert_eq!(
        approvers::parse(lines(65).as_bytes()),
        Err(ApproversError::TooMany)
    );
    let twice_id = format!("{}\n{}\n", key_line("a", 1), key_line("a", 2));
    assert_eq!(
        approvers::parse(twice_id.as_bytes()),
        Err(ApproversError::DuplicateId)
    );
    let twice_key = format!("{}\n{}\n", key_line("a", 1), key_line("b", 1));
    assert_eq!(
        approvers::parse(twice_key.as_bytes()),
        Err(ApproversError::DuplicateKey)
    );
    let mut big = "#".repeat(MAX_OUTPUT - 1);
    big.push('\n');
    assert_eq!(
        approvers::parse(big.as_bytes()),
        Ok(ApproversFile::default())
    );
    big.insert(0, '#');
    assert_eq!(
        approvers::parse(big.as_bytes()),
        Err(ApproversError::TooBig)
    );
}

#[test]
fn approvers_reasons() {
    let all = [
        ApproversError::BadLine,
        ApproversError::TooMany,
        ApproversError::DuplicateId,
        ApproversError::DuplicateKey,
        ApproversError::TooBig,
        ApproversError::Missing,
        ApproversError::NotRegular,
        ApproversError::BadOwner,
        ApproversError::BadMode,
        ApproversError::FileKey,
    ];
    assert_eq!(all.map(ApproversError::reason), approvers::REASONS);
    for e in all {
        assert!(Fact::ApproverKeys.can_print(&format!("invalid {}", e.reason())));
    }
}
