//! Approver keys and `SSHSIG` signatures for `gateway_tests.rs` and the unit tests of `src/main.rs`,
//! from fixed Ed25519 seeds: the test keys are made at run time, and no test reads a real key.

use ed25519_dalek::{Signer, SigningKey};
use protocol::sshsig::{BEGIN, END, HASH, NAMESPACE, PublicKey, SSH_ED25519};
use sha2::{Digest, Sha512};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
fn base64(data: &[u8]) -> String {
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

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// The public key of the seed.
pub fn public(seed: u8) -> PublicKey {
    PublicKey::Ed25519(key(seed).verifying_key().to_bytes())
}

/// The SHA-256 fingerprint of the seed's key.
pub fn fingerprint(seed: u8) -> String {
    public(seed).fingerprint()
}

/// A line of the tool-side approvers file: `<key id> <user> ssh-ed25519 <base64>`.
pub fn approvers_line(id: &str, user: &str, seed: u8) -> String {
    format!(
        "{id} {user} {SSH_ED25519} {}\n",
        base64(&public(seed).to_blob())
    )
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The armored `SSHSIG` signature of the seed's key over the bytes, in this namespace.
pub fn sign_in(bytes: &[u8], seed: u8, namespace: &str) -> String {
    let mut data = b"SSHSIG".to_vec();
    put_string(&mut data, namespace.as_bytes());
    put_string(&mut data, b"");
    put_string(&mut data, HASH.as_bytes());
    put_string(&mut data, &Sha512::digest(bytes));
    let mut signature = Vec::new();
    put_string(&mut signature, SSH_ED25519.as_bytes());
    put_string(&mut signature, &key(seed).sign(&data).to_bytes());
    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    put_string(&mut blob, &public(seed).to_blob());
    put_string(&mut blob, namespace.as_bytes());
    put_string(&mut blob, b"");
    put_string(&mut blob, HASH.as_bytes());
    put_string(&mut blob, &signature);
    let b64 = base64(&blob);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"))
}

/// The armored signature of the seed's key over the bytes, in the plan namespace.
pub fn sign(bytes: &[u8], seed: u8) -> String {
    sign_in(bytes, seed, NAMESPACE)
}

/// The SHA-256 of the bytes, as 64 lower-case hex digits.
pub fn sha256_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
