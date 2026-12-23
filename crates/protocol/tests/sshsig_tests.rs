//! The `SSHSIG` check: the vectors that `ssh-keygen -Y sign` made, and hardware-key signatures
//! built here from a fixed seed, as OpenSSH's PROTOCOL.u2f and `ssh-ed25519-sk.c` define them.

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use protocol::parse::approvers::{self, Approver};
use protocol::sshsig::{
    HASH, KeyId, MAX_SIGNATURE, NAMESPACE, PublicKey, SK_SSH_ED25519, SSH_ED25519, SigError,
    fingerprint_of_blob, fingerprint_of_public_key_line, verify, verify_in,
};
use sha2::{Digest, Sha256, Sha512};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const UP: u8 = 0x01;

fn vector(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sshsig")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn block() -> Vec<u8> {
    vector("block.plan").into_bytes()
}

/// The approver of a committed `.pub` file, under the id.
fn enrolled(id: &str, public: &str) -> Approver {
    let line = format!("{id} {}", vector(&format!("{public}.pub")));
    let mut list = approvers::parse(line.as_bytes()).unwrap().keys;
    assert_eq!(list.len(), 1);
    list.remove(0)
}

fn approver(id: &str, key: PublicKey) -> Approver {
    Approver {
        id: KeyId::new(id).unwrap(),
        key,
    }
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

fn b64_encode(data: &[u8]) -> String {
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

fn b64_decode(text: &str) -> Vec<u8> {
    let values: Vec<u32> = text
        .bytes()
        .filter(|&c| c != b'=')
        .map(|c| ALPHABET.iter().position(|&a| a == c).unwrap() as u32)
        .collect();
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let acc = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &v)| acc | v << (18 - 6 * i));
        out.extend_from_slice(&acc.to_be_bytes()[1..chunk.len()]);
    }
    out
}

fn armor(blob: &[u8]) -> String {
    let b64 = b64_encode(blob);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"))
}

fn dearmor(text: &str) -> Vec<u8> {
    let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    b64_decode(&b64)
}

/// The fields of an `SSHSIG` blob, to build one or to change one.
#[derive(Clone)]
struct Blob {
    version: u32,
    public_key: Vec<u8>,
    namespace: Vec<u8>,
    reserved: Vec<u8>,
    hash: Vec<u8>,
    signature: Vec<u8>,
}

impl Blob {
    fn read(blob: &[u8]) -> Self {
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

    fn bytes(&self) -> Vec<u8> {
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

    fn armored(&self) -> String {
        armor(&self.bytes())
    }
}

/// PROTOCOL.sshsig, "Signed Data".
fn signed_data(namespace: &[u8], reserved: &[u8], block: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    put_string(&mut data, namespace);
    put_string(&mut data, reserved);
    put_string(&mut data, b"sha512");
    put_string(&mut data, &Sha512::digest(block));
    data
}

fn seed_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn ed25519_key() -> PublicKey {
    PublicKey::Ed25519(seed_key().verifying_key().to_bytes())
}

fn sk_key(application: &str) -> PublicKey {
    PublicKey::SkEd25519 {
        key: seed_key().verifying_key().to_bytes(),
        application: application.to_string(),
    }
}

/// An `ssh-ed25519` signature blob from the seed key over the data.
fn ed25519_signature(data: &[u8]) -> Vec<u8> {
    let mut sig = Vec::new();
    put_string(&mut sig, SSH_ED25519.as_bytes());
    put_string(&mut sig, &seed_key().sign(data).to_bytes());
    sig
}

/// A hardware-key signature blob from the seed key: the key signs the SHA-256 of the application,
/// the flags, the counter and the SHA-256 of the data (`ssh_ed25519_sk_verify`).
fn sk_signature(application: &str, flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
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

fn blob(key: &PublicKey, signature: Vec<u8>) -> Blob {
    Blob {
        version: 1,
        public_key: key.to_blob(),
        namespace: NAMESPACE.as_bytes().to_vec(),
        reserved: Vec::new(),
        hash: HASH.as_bytes().to_vec(),
        signature,
    }
}

fn sk_blob(flags: u8, counter: u32) -> Blob {
    let data = signed_data(NAMESPACE.as_bytes(), b"", &block());
    blob(&sk_key("ssh:"), sk_signature("ssh:", flags, counter, &data))
}

#[test]
fn the_ssh_keygen_vector_verifies() {
    let sig = vector("block.plan.sig");
    let id = verify(&block(), &sig, &[enrolled("alice", "approver")]).unwrap();
    assert_eq!(id.as_str(), "alice");
    // The id comes from the approvers file, whichever line holds the key.
    let list = [enrolled("bob", "second"), enrolled("carol", "approver")];
    assert_eq!(verify(&block(), &sig, &list).unwrap().as_str(), "carol");
    // Without the final line feed too.
    assert_eq!(
        verify(&block(), sig.trim_end_matches('\n'), &list)
            .unwrap()
            .as_str(),
        "carol"
    );
}

#[test]
fn the_fingerprints_are_those_of_ssh_keygen() {
    for name in ["approver", "second"] {
        let printed = vector(&format!("{name}.fingerprint"));
        let fingerprint = printed.split(' ').nth(1).unwrap();
        assert_eq!(enrolled("a", name).key.fingerprint(), fingerprint, "{name}");
    }
}

/// A host key can be of any type: the fingerprint of an RSA and an Ed25519 `.pub` file is the one
/// that `ssh-keygen -l` printed for it.
#[test]
fn the_fingerprint_of_a_public_key_file_of_any_type() {
    for name in ["rsa", "approver", "second"] {
        let printed = vector(&format!("{name}.fingerprint"));
        let fingerprint = printed.split(' ').nth(1).unwrap();
        let file = vector(&format!("{name}.pub"));
        assert_eq!(
            fingerprint_of_public_key_line(&file).as_deref(),
            Some(fingerprint),
            "{name}"
        );
        // Without the comment and the line feed too.
        let bare = file.splitn(3, ' ').take(2).collect::<Vec<_>>().join(" ");
        assert_eq!(
            fingerprint_of_public_key_line(&bare).as_deref(),
            Some(fingerprint),
            "{name}"
        );
    }
    let key = ed25519_key();
    assert_eq!(fingerprint_of_blob(&key.to_blob()), key.fingerprint());
    let rsa = vector("rsa.pub");
    let b64 = rsa.split(' ').nth(1).unwrap();
    for bad in [
        String::new(),
        "ssh-rsa".to_string(),
        format!("ssh-ed25519 {b64}"),
        format!("ssh-rsa  {b64}"),
        format!("ssh-rsa {}", &b64[1..]),
        format!(" ssh-rsa {b64}"),
    ] {
        assert_eq!(fingerprint_of_public_key_line(&bad), None, "{bad:?}");
    }
}

#[test]
fn a_changed_or_wrong_signature_is_signature_invalid() {
    let sig = vector("block.plan.sig");
    let list = [enrolled("alice", "approver")];
    let invalid = |block: &[u8], text: &str, name: &str| {
        assert_eq!(
            verify(block, text, &list),
            Err(SigError::SignatureInvalid),
            "{name}"
        );
    };
    let mut changed = block();
    changed[20] ^= 1;
    invalid(&changed, &sig, "a changed byte of the block");
    invalid(
        &block(),
        &vector("other-namespace.sig"),
        "another namespace",
    );
    invalid(&block(), &vector("sha256.sig"), "hashalg=sha256");

    let good = Blob::read(&dearmor(&sig));
    let mut b = good.clone();
    let last = b.signature.len() - 1;
    b.signature[last] ^= 1;
    invalid(&block(), &b.armored(), "a changed signature byte");
    let mut b = good.clone();
    b.version = 2;
    invalid(&block(), &b.armored(), "version 2");
    let mut b = good.clone();
    b.signature.push(0);
    invalid(&block(), &b.armored(), "a byte after the Ed25519 signature");
    let mut b = good.clone();
    b.signature.truncate(b.signature.len() - 1);
    invalid(&block(), &b.armored(), "a short Ed25519 signature");

    let bytes = good.bytes();
    assert_eq!(
        verify(&block(), &armor(&bytes), &list).unwrap().as_str(),
        "alice"
    );
    invalid(
        &block(),
        &armor(&bytes[..bytes.len() - 1]),
        "a truncated blob",
    );
    invalid(
        &block(),
        &armor(&[&bytes[..], &[0]].concat()),
        "a padded blob",
    );
    let mut magic = bytes.clone();
    magic[0] = b's';
    invalid(&block(), &armor(&magic), "another magic");

    invalid(
        &block(),
        &sig.replace(BEGIN, "-----BEGIN SSH SIGNATURE----"),
        "a wrong armor line",
    );
    invalid(
        &block(),
        &sig.replace(END, "-----END SIGNATURE-----"),
        "a wrong end line",
    );
    invalid(&block(), &sig.replace('\n', "\r\n"), "CR line endings");
    invalid(&block(), &format!("{sig}\n"), "two final line feeds");
    invalid(&block(), &format!(" {sig}"), "a byte before the armor");
    invalid(
        &block(),
        &sig.replacen('\n', "\n\n", 2),
        "an empty base64 line",
    );
    invalid(&block(), &format!("{BEGIN}\n{END}\n"), "no base64 line");
    invalid(&block(), "", "empty");

    // The base64 ends in one `=`: the character before it holds two bits that must be zero.
    let end = sig.find("=\n").unwrap();
    let c = sig.as_bytes()[end - 1];
    let value = ALPHABET.iter().position(|&a| a == c).unwrap();
    assert_eq!(value % 4, 0);
    let mut non_canonical = sig.clone().into_bytes();
    non_canonical[end - 1] = ALPHABET[value + 1];
    invalid(
        &block(),
        std::str::from_utf8(&non_canonical).unwrap(),
        "a non-canonical last base64 character",
    );
}

#[test]
fn a_signature_over_8192_bytes_is_signature_invalid() {
    // A large `reserved` field makes a valid signature of any length.
    let key = ed25519_key();
    let list = [approver("big", key.clone())];
    let armored = |reserved: Vec<u8>| {
        let data = signed_data(NAMESPACE.as_bytes(), &reserved, &block());
        let mut b = blob(&key, ed25519_signature(&data));
        b.reserved = reserved;
        b.armored()
    };
    let size = |n: usize| armored(vec![b'r'; n]).len();
    let mut n = 5000;
    while size(n + 1) <= MAX_SIGNATURE {
        n += 1;
    }
    let fits = armored(vec![b'r'; n]);
    assert!(fits.len() <= MAX_SIGNATURE && fits.len() > MAX_SIGNATURE - 8);
    assert_eq!(verify(&block(), &fits, &list).unwrap().as_str(), "big");
    let over = armored(vec![b'r'; n + 1]);
    assert!(over.len() > MAX_SIGNATURE);
    assert_eq!(
        verify(&block(), &over, &list),
        Err(SigError::SignatureInvalid)
    );
}

#[test]
fn a_key_that_is_not_enrolled_is_key_unknown() {
    let sig = vector("block.plan.sig");
    assert_eq!(verify(&block(), &sig, &[]), Err(SigError::KeyUnknown));
    assert_eq!(
        verify(&block(), &sig, &[enrolled("bob", "second")]),
        Err(SigError::KeyUnknown)
    );
    // An RSA key is no key that PublicKey reads, so it is enrolled nowhere.
    assert_eq!(
        verify(
            &block(),
            &vector("rsa.sig"),
            &[enrolled("alice", "approver")]
        ),
        Err(SigError::KeyUnknown)
    );
    assert_eq!(SigError::KeyUnknown.reason(), "key_unknown");
    assert_eq!(SigError::SignatureInvalid.reason(), "signature_invalid");
}

#[test]
fn a_seed_key_signature_verifies() {
    let data = signed_data(NAMESPACE.as_bytes(), b"", &block());
    let b = blob(&ed25519_key(), ed25519_signature(&data));
    let list = [approver("seed", ed25519_key())];
    assert_eq!(
        verify(&block(), &b.armored(), &list).unwrap().as_str(),
        "seed"
    );
}

#[test]
fn a_hardware_key_signature_verifies_with_user_presence() {
    let list = [approver("fido", sk_key("ssh:"))];
    for (flags, counter) in [(UP, 42), (UP | 0x04, 0), (0xff, u32::MAX)] {
        let sig = sk_blob(flags, counter).armored();
        assert_eq!(verify(&block(), &sig, &list).unwrap().as_str(), "fido");
    }
    let mut changed = block();
    changed[0] ^= 1;
    assert_eq!(
        verify(&changed, &sk_blob(UP, 42).armored(), &list),
        Err(SigError::SignatureInvalid)
    );
}

/// A signature counts in the namespace that it was made in, and in no other.
#[test]
fn a_signature_verifies_only_in_its_own_namespace() {
    const OTHER: &str = "seawall-test";
    let list = [
        approver("seed", ed25519_key()),
        approver("fido", sk_key("ssh:")),
    ];
    let signed_in = |namespace: &str| {
        let data = signed_data(namespace.as_bytes(), b"", &block());
        let mut plain = blob(&ed25519_key(), ed25519_signature(&data));
        plain.namespace = namespace.as_bytes().to_vec();
        let mut sk = blob(&sk_key("ssh:"), sk_signature("ssh:", UP, 42, &data));
        sk.namespace = namespace.as_bytes().to_vec();
        [("seed", plain.armored()), ("fido", sk.armored())]
    };
    for (id, sig) in signed_in(OTHER) {
        let found = verify_in(OTHER, &block(), &sig, &list).unwrap();
        assert_eq!(found.as_str(), id);
        assert_eq!(
            verify(&block(), &sig, &list),
            Err(SigError::SignatureInvalid),
            "{id}"
        );
    }
    for (id, sig) in signed_in(NAMESPACE) {
        assert_eq!(verify(&block(), &sig, &list).unwrap().as_str(), id);
        assert_eq!(
            verify_in(OTHER, &block(), &sig, &list),
            Err(SigError::SignatureInvalid),
            "{id}"
        );
    }
}

#[test]
fn a_hardware_key_signature_out_of_its_form_is_signature_invalid() {
    let list = [approver("fido", sk_key("ssh:"))];
    let invalid = |b: &Blob, name: &str| {
        assert_eq!(
            verify(&block(), &b.armored(), &list),
            Err(SigError::SignatureInvalid),
            "{name}"
        );
    };
    invalid(&sk_blob(0x00, 42), "no user-presence flag");
    invalid(&sk_blob(0x04, 42), "user verification without presence");
    let good = sk_blob(UP, 42);
    let n = good.signature.len();
    let mut b = good.clone();
    b.signature[n - 1] ^= 1;
    invalid(&b, "a changed counter");
    let mut b = good.clone();
    b.signature[n - 5] = UP | 0x04;
    invalid(&b, "changed flags");
    let mut b = good.clone();
    b.signature.push(0);
    invalid(&b, "a byte after the counter");
    let mut b = good.clone();
    b.signature.truncate(n - 1);
    invalid(&b, "a short counter");
    let mut b = good.clone();
    b.namespace = b"other-namespace".to_vec();
    invalid(&b, "another namespace");
}

#[test]
fn a_signature_type_that_differs_from_the_key_is_signature_invalid() {
    let data = signed_data(NAMESPACE.as_bytes(), b"", &block());
    // The enrolled ssh-ed25519 key and a hardware-key signature blob.
    let b = blob(&ed25519_key(), sk_signature("ssh:", UP, 1, &data));
    assert_eq!(
        verify(&block(), &b.armored(), &[approver("plain", ed25519_key())]),
        Err(SigError::SignatureInvalid)
    );
    // The enrolled hardware key and an ssh-ed25519 signature blob.
    let b = blob(&sk_key("ssh:"), ed25519_signature(&data));
    assert_eq!(
        verify(&block(), &b.armored(), &[approver("fido", sk_key("ssh:"))]),
        Err(SigError::SignatureInvalid)
    );
}

#[test]
fn a_hardware_key_with_another_application_or_type_is_key_unknown() {
    let sig = sk_blob(UP, 42).armored();
    assert_eq!(
        verify(&block(), &sig, &[approver("fido", sk_key("ssh:other"))]),
        Err(SigError::KeyUnknown)
    );
    // The same 32-byte key enrolled as ssh-ed25519.
    assert_eq!(
        verify(&block(), &sig, &[approver("plain", ed25519_key())]),
        Err(SigError::KeyUnknown)
    );
}

#[test]
fn a_signature_that_only_plain_verify_accepts_is_signature_invalid() {
    // The identity point as the key, and the signature R = identity, S = 0. Plain Ed25519
    // verification accepts it for every message, and verify_strict refuses the small-order key.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut raw = [0u8; 64];
    raw[0] = 1;
    let data = signed_data(NAMESPACE.as_bytes(), b"", &block());
    let ed_sig = Signature::from_bytes(&raw);
    let verifying = VerifyingKey::from_bytes(&identity).unwrap();
    assert!(verifying.verify(&data, &ed_sig).is_ok());
    assert!(verifying.verify_strict(&data, &ed_sig).is_err());

    let key = PublicKey::Ed25519(identity);
    let mut sig = Vec::new();
    put_string(&mut sig, SSH_ED25519.as_bytes());
    put_string(&mut sig, &raw);
    let b = blob(&key, sig);
    assert_eq!(
        verify(&block(), &b.armored(), &[approver("weak", key)]),
        Err(SigError::SignatureInvalid)
    );
}

#[test]
fn public_keys_round_trip_their_blobs() {
    for key in [ed25519_key(), sk_key("ssh:"), sk_key("ssh:seawall")] {
        assert_eq!(PublicKey::from_blob(&key.to_blob()), Some(key.clone()));
        let mut long = key.to_blob();
        long.push(0);
        assert_eq!(PublicKey::from_blob(&long), None);
        let short = key.to_blob();
        assert_eq!(PublicKey::from_blob(&short[..short.len() - 1]), None);
    }
    let mut empty_app = Vec::new();
    put_string(&mut empty_app, SK_SSH_ED25519.as_bytes());
    put_string(&mut empty_app, &[1u8; 32]);
    put_string(&mut empty_app, b"");
    assert_eq!(PublicKey::from_blob(&empty_app), None);
    let mut short_key = Vec::new();
    put_string(&mut short_key, SSH_ED25519.as_bytes());
    put_string(&mut short_key, &[1u8; 31]);
    assert_eq!(PublicKey::from_blob(&short_key), None);
}
