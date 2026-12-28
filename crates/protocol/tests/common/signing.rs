// Each test file that includes this module uses only some of its items, and
// `cargo clippy --all-targets -- -D warnings` fails on the rest, so dead code is allowed here.
#![allow(dead_code)]

//! `SSHSIG` signatures made here from a fixed seed, as OpenSSH's PROTOCOL.sshsig, PROTOCOL.u2f and
//! `ssh-ed25519-sk.c` define them.

use ed25519_dalek::{Signer, SigningKey};
use protocol::parse::approvers::Approver;
use protocol::sshsig::{HASH, KeyId, NAMESPACE, PublicKey, SK_SSH_ED25519, SSH_ED25519};
use sha2::{Digest, Sha256, Sha512};

pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
pub const END: &str = "-----END SSH SIGNATURE-----";
pub fn approver(id: &str, key: PublicKey) -> Approver {
    Approver {
        id: KeyId::new(id).unwrap(),
        key,
    }
}

pub fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn b64_encode(data: &[u8]) -> String {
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

pub fn armor(blob: &[u8]) -> String {
    let b64 = b64_encode(blob);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"))
}

/// The fields of an `SSHSIG` blob, to build one or to change one.
#[derive(Clone)]
pub struct Blob {
    pub version: u32,
    pub public_key: Vec<u8>,
    pub namespace: Vec<u8>,
    pub reserved: Vec<u8>,
    pub hash: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Blob {
    pub fn read(blob: &[u8]) -> Self {
        assert_eq!(&blob[..6], b"SSHSIG");
        let version = u32::from_be_bytes(blob[6..10].try_into().unwrap());
        let mut rest = &blob[10..];
        let mut string = || {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let s = rest[4..4 + len].to_vec();
            rest = &rest[4 + len..];
            s
        };
        let b = Self {
            version,
            public_key: string(),
            namespace: string(),
            reserved: string(),
            hash: string(),
            signature: string(),
        };
        assert!(rest.is_empty());
        b
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        for field in [
            &self.public_key,
            &self.namespace,
            &self.reserved,
            &self.hash,
            &self.signature,
        ] {
            put_string(&mut out, field);
        }
        out
    }

    pub fn armored(&self) -> String {
        armor(&self.bytes())
    }
}

/// PROTOCOL.sshsig, "Signed Data".
pub fn signed_data(namespace: &[u8], reserved: &[u8], block: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    put_string(&mut data, namespace);
    put_string(&mut data, reserved);
    put_string(&mut data, b"sha512");
    put_string(&mut data, &Sha512::digest(block));
    data
}

pub fn seed_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub fn ed25519_key() -> PublicKey {
    PublicKey::Ed25519(seed_key().verifying_key().to_bytes())
}

pub fn sk_key(application: &str) -> PublicKey {
    PublicKey::SkEd25519 {
        key: seed_key().verifying_key().to_bytes(),
        application: application.to_string(),
    }
}

/// An `ssh-ed25519` signature blob from the seed key over the data.
pub fn ed25519_signature(data: &[u8]) -> Vec<u8> {
    let mut sig = Vec::new();
    put_string(&mut sig, SSH_ED25519.as_bytes());
    put_string(&mut sig, &seed_key().sign(data).to_bytes());
    sig
}

/// A hardware-key signature blob from the seed key: the key signs the SHA-256 of the application,
/// the flags, the counter and the SHA-256 of the data (`ssh_ed25519_sk_verify`).
pub fn sk_signature(application: &str, flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
    let mut message = Sha256::digest(application.as_bytes()).to_vec();
    message.push(flags);
    message.extend_from_slice(&counter.to_be_bytes());
    message.extend_from_slice(&Sha256::digest(data));
    let mut sig = Vec::new();
    put_string(&mut sig, SK_SSH_ED25519.as_bytes());
    put_string(&mut sig, &seed_key().sign(&message).to_bytes());
    sig.push(flags);
    sig.extend_from_slice(&counter.to_be_bytes());
    sig
}

pub fn blob(key: &PublicKey, signature: Vec<u8>) -> Blob {
    Blob {
        version: 1,
        public_key: key.to_blob(),
        namespace: NAMESPACE.as_bytes().to_vec(),
        reserved: Vec::new(),
        hash: HASH.as_bytes().to_vec(),
        signature,
    }
}
